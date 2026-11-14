#define _WINSOCK_DEPRECATED_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#include <wincrypt.h>
#include <bcrypt.h>

#include <iostream>
#include <string>
#include <vector>
#include <set>
#include <map>
#include <deque>
#include <sstream>
#include <iomanip>
#include <fstream>
#include <algorithm>
#include <thread>
#include <mutex>
#include <atomic>
#include <filesystem>
#include <cwctype>
#include <cstring>

#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")
#endif

#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif

namespace fs = std::filesystem;

#define DEFAULT_SERVER_IP "127.0.0.1"
#define SERVER_PORT "5555"
#define PROTOCOL_VERSION "1.1"
#define MAX_CONNECT_ATTEMPTS 30
#define MAX_PENDING_MESSAGES 1000
#define MAX_ACCUMULATOR_BYTES (1024 * 1024)
#define HEARTBEAT_INTERVAL_MS 15000

// ---------------------------------------------------------------- глобальное состояние

std::set<std::string> g_whitelist;
std::map<std::string, std::string> g_blacklist;
std::mutex g_policyMutex;

std::string g_hostname = "UNKNOWN_ENDPOINT";
std::string g_serverHost = DEFAULT_SERVER_IP;
std::string g_sharedSecret;
fs::path g_baseDir;
fs::path g_whitelistFile;
fs::path g_blacklistFile;
DWORD g_scanIntervalMs = 2500;

std::atomic<bool> g_running(true);

enum NetState { NET_CONNECTING, NET_CONNECTED, NET_RECONNECTING, NET_AUTH_FAILED, NET_GAVE_UP };
std::atomic<int> g_netState(NET_CONNECTING);

std::mutex g_sockMutex;  // защищает g_clientSocket и отправку
SOCKET g_clientSocket = INVALID_SOCKET;
std::deque<std::string> g_pending;  // события, накопленные без связи

// Защищённые процессы: защищены, только если запущены из каталога Windows,
// чтобы вредонос с именем svchost.exe в Downloads можно было закрыть.
const std::set<std::wstring> g_protectedProcesses = {
    L"system", L"registry", L"smss.exe", L"csrss.exe", L"wininit.exe", L"services.exe",
    L"lsass.exe", L"lsaiso.exe", L"winlogon.exe", L"svchost.exe", L"explorer.exe",
    L"dwm.exe", L"fontdrvhost.exe", L"conhost.exe", L"sihost.exe", L"taskhostw.exe",
    L"ctfmon.exe", L"spoolsv.exe", L"logonui.exe", L"userinit.exe"
};

std::mutex g_coutMutex;
struct Out {
    std::ostringstream ss;
    template <class T> Out& operator<<(const T& v) { ss << v; return *this; }
    ~Out() {
        std::lock_guard<std::mutex> lock(g_coutMutex);
        std::cout << ss.str() << std::flush;
    }
};

// ---------------------------------------------------------------- строки

std::string WideToUTF8(const std::wstring& wstr) {
    if (wstr.empty()) return "";
    int sizeNeeded = WideCharToMultiByte(CP_UTF8, 0, &wstr[0], (int)wstr.size(), NULL, 0, NULL, NULL);
    std::string strTo(sizeNeeded, 0);
    WideCharToMultiByte(CP_UTF8, 0, &wstr[0], (int)wstr.size(), &strTo[0], sizeNeeded, NULL, NULL);
    return strTo;
}

std::wstring ToLowerW(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return (wchar_t)std::towlower(c); });
    return s;
}

std::string ToLowerA(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return (char)std::tolower(c); });
    return s;
}

std::string Trim(const std::string& s) {
    size_t b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return "";
    size_t e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

bool IsValidSha256(const std::string& h) {
    if (h.length() != 64) return false;
    for (char c : h) {
        if (!std::isxdigit((unsigned char)c)) return false;
    }
    return true;
}

std::string ToHex(const unsigned char* data, size_t len) {
    std::ostringstream oss;
    for (size_t i = 0; i < len; i++) oss << std::hex << std::setw(2) << std::setfill('0') << (int)data[i];
    return oss.str();
}

std::string EscapeJsonString(const std::string& input) {
    std::string output;
    output.reserve(input.length() + 8);
    for (unsigned char c : input) {
        switch (c) {
            case '"':  output += "\\\""; break;
            case '\\': output += "\\\\"; break;
            case '\b': output += "\\b"; break;
            case '\f': output += "\\f"; break;
            case '\n': output += "\\n"; break;
            case '\r': output += "\\r"; break;
            case '\t': output += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", (int)c);
                    output += buf;
                } else {
                    output += (char)c;
                }
        }
    }
    return output;
}

// ---------------------------------------------------------------- минимальный JSON-парсер
// Разбирает только плоский объект {"ключ": строка | число | true | false | null, ...}.
// Этого достаточно для протокола; всё остальное считается некорректной командой.

struct JsonValue {
    enum Type { STR, INT, NUM, BOOL, NUL } type = NUL;
    std::string str;
    long long num = 0;
    bool b = false;
};

class FlatJsonParser {
public:
    explicit FlatJsonParser(const std::string& s) : s_(s) {}

    bool Parse(std::map<std::string, JsonValue>& out) {
        Ws();
        if (!Eat('{')) return false;
        Ws();
        if (Eat('}')) return End();
        while (true) {
            std::string key;
            Ws();
            if (!ParseString(key)) return false;
            Ws();
            if (!Eat(':')) return false;
            Ws();
            JsonValue v;
            if (!ParseValue(v)) return false;
            out[key] = v;
            Ws();
            if (Eat(',')) continue;
            if (Eat('}')) return End();
            return false;
        }
    }

private:
    const std::string& s_;
    size_t i_ = 0;

    void Ws() { while (i_ < s_.size() && std::isspace((unsigned char)s_[i_])) i_++; }
    bool Eat(char c) { if (i_ < s_.size() && s_[i_] == c) { i_++; return true; } return false; }
    bool End() { Ws(); return i_ == s_.size(); }

    static void AppendUtf8(std::string& out, unsigned cp) {
        if (cp < 0x80) out += (char)cp;
        else if (cp < 0x800) { out += (char)(0xC0 | (cp >> 6)); out += (char)(0x80 | (cp & 0x3F)); }
        else if (cp < 0x10000) {
            out += (char)(0xE0 | (cp >> 12)); out += (char)(0x80 | ((cp >> 6) & 0x3F));
            out += (char)(0x80 | (cp & 0x3F));
        } else {
            out += (char)(0xF0 | (cp >> 18)); out += (char)(0x80 | ((cp >> 12) & 0x3F));
            out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F));
        }
    }

    bool Hex4(unsigned& cp) {
        if (i_ + 4 > s_.size()) return false;
        cp = 0;
        for (int k = 0; k < 4; k++) {
            char c = s_[i_++];
            if (!std::isxdigit((unsigned char)c)) return false;
            cp = cp * 16 + (unsigned)(std::isdigit((unsigned char)c) ? c - '0' : (std::tolower(c) - 'a' + 10));
        }
        return true;
    }

    bool ParseString(std::string& out) {
        if (!Eat('"')) return false;
        while (i_ < s_.size()) {
            char c = s_[i_++];
            if (c == '"') return true;
            if ((unsigned char)c < 0x20) return false;
            if (c != '\\') { out += c; continue; }
            if (i_ >= s_.size()) return false;
            char e = s_[i_++];
            switch (e) {
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                case 'u': {
                    unsigned cp;
                    if (!Hex4(cp)) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF && i_ + 1 < s_.size() && s_[i_] == '\\' && s_[i_ + 1] == 'u') {
                        i_ += 2;
                        unsigned lo;
                        if (!Hex4(lo) || lo < 0xDC00 || lo > 0xDFFF) return false;
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    }
                    AppendUtf8(out, cp);
                    break;
                }
                default: return false;
            }
        }
        return false;
    }

    bool ParseValue(JsonValue& v) {
        if (i_ >= s_.size()) return false;
        char c = s_[i_];
        if (c == '"') { v.type = JsonValue::STR; return ParseString(v.str); }
        if (s_.compare(i_, 4, "true") == 0) { i_ += 4; v.type = JsonValue::BOOL; v.b = true; return true; }
        if (s_.compare(i_, 5, "false") == 0) { i_ += 5; v.type = JsonValue::BOOL; v.b = false; return true; }
        if (s_.compare(i_, 4, "null") == 0) { i_ += 4; v.type = JsonValue::NUL; return true; }
        if (c == '-' || std::isdigit((unsigned char)c)) {
            size_t start = i_;
            if (s_[i_] == '-') i_++;
            size_t digitsStart = i_;
            while (i_ < s_.size() && std::isdigit((unsigned char)s_[i_])) i_++;
            if (i_ == digitsStart) return false;
            bool isInt = true;
            if (i_ < s_.size() && (s_[i_] == '.' || s_[i_] == 'e' || s_[i_] == 'E')) {
                isInt = false;
                while (i_ < s_.size() && (std::isdigit((unsigned char)s_[i_]) || std::strchr(".eE+-", s_[i_]))) i_++;
            }
            std::string num = s_.substr(start, i_ - start);
            if (isInt && num.size() <= 18) {
                v.type = JsonValue::INT;
                v.num = std::stoll(num);
            } else {
                v.type = JsonValue::NUM;
            }
            return true;
        }
        return false;  // вложенные объекты и массивы протоколом не используются
    }
};

bool ParseFlatJson(const std::string& line, std::map<std::string, JsonValue>& out) {
    try {
        return FlatJsonParser(line).Parse(out);
    } catch (const std::exception&) {
        return false;
    }
}

std::string GetStr(const std::map<std::string, JsonValue>& m, const std::string& key) {
    auto it = m.find(key);
    return (it != m.end() && it->second.type == JsonValue::STR) ? it->second.str : "";
}

bool GetInt(const std::map<std::string, JsonValue>& m, const std::string& key, long long& out) {
    auto it = m.find(key);
    if (it == m.end() || it->second.type != JsonValue::INT) return false;
    out = it->second.num;
    return true;
}

// ---------------------------------------------------------------- криптография

std::string HmacSha256Hex(const std::string& key, const std::string& msg) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    std::string result;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG)))
        return "";
    if (BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, NULL, 0, (PUCHAR)key.data(), (ULONG)key.size(), 0))) {
        if (BCRYPT_SUCCESS(BCryptHashData(hHash, (PUCHAR)msg.data(), (ULONG)msg.size(), 0))) {
            unsigned char digest[32];
            if (BCRYPT_SUCCESS(BCryptFinishHash(hHash, digest, sizeof(digest), 0))) result = ToHex(digest, 32);
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return result;
}

std::string RandomHex(size_t bytes) {
    std::vector<unsigned char> buf(bytes);
    if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, buf.data(), (ULONG)bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) return "";
    return ToHex(buf.data(), bytes);
}

bool ConstantTimeEquals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

std::string CalculateSHA256(const std::wstring& filePath) {
    // 32-битная сборка под WOW64: без этого C:\Windows\System32 перенаправляется в SysWOW64
    PVOID oldRedirection = NULL;
    BOOL redirectionDisabled = Wow64DisableWow64FsRedirection(&oldRedirection);
    HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (redirectionDisabled) Wow64RevertWow64FsRedirection(oldRedirection);
    if (hFile == INVALID_HANDLE_VALUE) return "";

    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    std::string hashString = "";

    if (CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        if (CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
            BYTE buffer[4096];
            DWORD bytesRead = 0;
            bool ok = true;
            while (true) {
                if (!ReadFile(hFile, buffer, sizeof(buffer), &bytesRead, NULL)) { ok = false; break; }
                if (bytesRead == 0) break;
                if (!CryptHashData(hHash, buffer, bytesRead, 0)) { ok = false; break; }
            }
            BYTE rgbHash[32];
            DWORD cbHash = 32;
            if (ok && CryptGetHashParam(hHash, HP_HASHVAL, rgbHash, &cbHash, 0)) {
                hashString = ToHex(rgbHash, cbHash);
            }
            CryptDestroyHash(hHash);
        }
        CryptReleaseContext(hProv, 0);
    }
    CloseHandle(hFile);
    return hashString;
}

// ---------------------------------------------------------------- система

std::string GetLocalHostName() {
    wchar_t buffer[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD size = sizeof(buffer) / sizeof(buffer[0]);
    if (GetComputerNameW(buffer, &size)) {
        return WideToUTF8(buffer);
    }
    return "HOST_ENDPOINT";
}

fs::path GetExeDir() {
    wchar_t buf[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return fs::current_path();
    return fs::path(buf).parent_path();
}

bool IsRunAsAdministrator() {
    BOOL isAdmin = FALSE;
    PSID adminGroup = NULL;
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&ntAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
        if (!CheckTokenMembership(NULL, adminGroup, &isAdmin)) isAdmin = FALSE;
        FreeSid(adminGroup);
    }
    return isAdmin == TRUE;
}

bool GetProcessStartTime(HANDLE hProcess, unsigned __int64& startTime) {
    FILETIME ftCreation, ftExit, ftKernel, ftUser;
    if (!GetProcessTimes(hProcess, &ftCreation, &ftExit, &ftKernel, &ftUser)) return false;
    ULARGE_INTEGER uli;
    uli.LowPart = ftCreation.dwLowDateTime;
    uli.HighPart = ftCreation.dwHighDateTime;
    startTime = uli.QuadPart;
    return startTime != 0;
}

bool GetProcessImagePath(HANDLE hProcess, std::wstring& path) {
    wchar_t buf[32768];
    DWORD size = sizeof(buf) / sizeof(buf[0]);
    if (!QueryFullProcessImageNameW(hProcess, 0, buf, &size)) return false;
    path.assign(buf, size);
    return true;
}

bool IsProtectedImage(const std::wstring& fullPath) {
    std::wstring lower = ToLowerW(fullPath);
    size_t slash = lower.find_last_of(L"\\/");
    std::wstring name = (slash == std::wstring::npos) ? lower : lower.substr(slash + 1);
    if (g_protectedProcesses.count(name) == 0) return false;

    wchar_t winDir[MAX_PATH];
    UINT n = GetWindowsDirectoryW(winDir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return true;  // не удалось проверить каталог — перестраховаться
    std::wstring prefix = ToLowerW(winDir) + L"\\";
    return lower.compare(0, prefix.size(), prefix) == 0;
}

std::string EvaluateRiskLevel(const std::wstring& path) {
    std::wstring p = ToLowerW(path);
    auto has = [&](const wchar_t* s) { return p.find(s) != std::wstring::npos; };

    if (has(L"\\temp\\") || has(L"\\tmp\\") || has(L"\\downloads\\")) return "CRITICAL";
    if (has(L"\\appdata\\local\\")) {
        if (has(L"\\appdata\\local\\programs\\") || has(L"\\appdata\\local\\microsoft\\")) return "MEDIUM";
        return "HIGH";
    }
    if (has(L"\\appdata\\") || has(L"\\program files\\") || has(L"\\program files (x86)\\")) return "MEDIUM";
    return "HIGH";
}

// ---------------------------------------------------------------- файлы политики

bool WriteFileAtomic(const fs::path& target, const std::string& content) {
    fs::path tmp = target;
    tmp += L".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f.is_open()) return false;
        f << content;
        if (!f.good()) return false;
    }
    std::error_code ec;
    fs::rename(tmp, target, ec);
    if (ec) {
        fs::remove(tmp, ec);
        return false;
    }
    return true;
}

// Вызывать с захваченным g_policyMutex
void SaveWhitelistFileLocked() {
    std::ostringstream out;
    out << "{\n  \"description\": \"Baseline\",\n  \"allowed_hashes\": [\n";
    bool first = true;
    for (const auto& hash : g_whitelist) {
        if (!first) out << ",\n";
        out << "    \"" << hash << "\"";
        first = false;
    }
    out << "\n  ]\n}\n";
    if (!WriteFileAtomic(g_whitelistFile, out.str())) {
        Out() << "\n\033[91m[!] Не удалось сохранить " << g_whitelistFile.u8string() << "\033[0m\n";
    }
}

// Вызывать с захваченным g_policyMutex
void SaveBlacklistFileLocked() {
    std::ostringstream out;
    out << "{\n  \"description\": \"Blocked hashes (mode: kill | alert)\",\n  \"blocked\": {\n";
    bool first = true;
    for (const auto& kv : g_blacklist) {
        if (!first) out << ",\n";
        out << "    \"" << kv.first << "\": \"" << kv.second << "\"";
        first = false;
    }
    out << "\n  }\n}\n";
    if (!WriteFileAtomic(g_blacklistFile, out.str())) {
        Out() << "\n\033[91m[!] Не удалось сохранить " << g_blacklistFile.u8string() << "\033[0m\n";
    }
}

// Возвращает все строки в кавычках из строки файла
std::vector<std::string> QuotedTokens(const std::string& line) {
    std::vector<std::string> tokens;
    size_t pos = 0;
    while (true) {
        size_t a = line.find('"', pos);
        if (a == std::string::npos) break;
        size_t b = line.find('"', a + 1);
        if (b == std::string::npos) break;
        tokens.push_back(line.substr(a + 1, b - a - 1));
        pos = b + 1;
    }
    return tokens;
}

void LoadWhitelistFile() {
    std::ifstream file(g_whitelistFile);
    if (!file.is_open()) {
        Out() << "\n\033[91m[!] ВНИМАНИЕ: Файл whitelist.json НЕ НАЙДЕН!\033[0m\n"
              << "    Путь: " << g_whitelistFile.u8string() << "\n"
              << "    Все программы будут считаться подозрительными.\n"
              << "    Создан пустой whitelist.json, добавляйте доверенные хэши командой 'allow'.\n\n";
        std::lock_guard<std::mutex> lock(g_policyMutex);
        SaveWhitelistFileLocked();
        return;
    }

    int loaded = 0, invalid = 0;
    std::string line;
    std::lock_guard<std::mutex> lock(g_policyMutex);
    while (std::getline(file, line)) {
        for (const std::string& token : QuotedTokens(line)) {
            if (token.length() != 64) continue;
            if (IsValidSha256(token)) {
                g_whitelist.insert(ToLowerA(token));
                loaded++;
            } else {
                invalid++;
            }
        }
    }
    if (invalid > 0) {
        Out() << "\033[93m[!] В whitelist.json пропущено некорректных хэшей: " << invalid << "\033[0m\n";
    }
    if (loaded == 0) {
        Out() << "\n\033[93m[!] ПРЕДУПРЕЖДЕНИЕ: whitelist.json найден, но не содержит корректных хэшей!\033[0m\n"
              << "    Все программы будут считаться подозрительными.\n\n";
    }
}

void LoadBlacklistFile() {
    std::ifstream file(g_blacklistFile);
    if (!file.is_open()) return;
    std::string line;
    std::lock_guard<std::mutex> lock(g_policyMutex);
    while (std::getline(file, line)) {
        std::vector<std::string> t = QuotedTokens(line);
        if (t.size() >= 2 && IsValidSha256(t[0]) && (t[1] == "kill" || t[1] == "alert")) {
            std::string h = ToLowerA(t[0]);
            if (g_whitelist.count(h) == 0) g_blacklist[h] = t[1];
        }
    }
}

std::string LoadSharedSecret() {
    char* env = nullptr;
    size_t len = 0;
    std::string secret;
    if (_dupenv_s(&env, &len, "HIDS_SECRET") == 0 && env != nullptr) {
        secret = Trim(env);
        free(env);
    }
    if (!secret.empty()) return secret;

    for (const fs::path& p : {g_baseDir / L"hids_secret.key", fs::current_path() / L"hids_secret.key"}) {
        std::ifstream f(p);
        if (f.is_open()) {
            std::string value;
            std::getline(f, value);
            value = Trim(value);
            if (!value.empty()) return value;
        }
    }
    return "";
}

// ---------------------------------------------------------------- сеть

void CloseClientSocket() {
    std::lock_guard<std::mutex> lock(g_sockMutex);
    if (g_clientSocket != INVALID_SOCKET) {
        shutdown(g_clientSocket, SD_BOTH);
        closesocket(g_clientSocket);
        g_clientSocket = INVALID_SOCKET;
    }
}

// Вызывать с захваченным g_sockMutex
bool SendRawLocked(const std::string& msg) {
    if (g_clientSocket == INVALID_SOCKET) return false;
    size_t sent = 0;
    while (sent < msg.size()) {
        int n = send(g_clientSocket, msg.c_str() + sent, (int)(msg.size() - sent), 0);
        if (n == SOCKET_ERROR || n == 0) {
            shutdown(g_clientSocket, SD_BOTH);  // поток приёма увидит разрыв и переподключится
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

// Отправить событие; если связи нет — сохранить в очередь и отправить после переподключения
void SendMessageLine(const std::string& msg, bool queueIfOffline = true) {
    std::lock_guard<std::mutex> lock(g_sockMutex);
    if (g_netState == NET_CONNECTED && SendRawLocked(msg)) return;
    if (!queueIfOffline) return;
    if (g_pending.size() >= MAX_PENDING_MESSAGES) g_pending.pop_front();
    g_pending.push_back(msg);
}

void FlushPending() {
    std::lock_guard<std::mutex> lock(g_sockMutex);
    size_t count = g_pending.size();
    while (!g_pending.empty()) {
        if (!SendRawLocked(g_pending.front())) return;
        g_pending.pop_front();
    }
    if (count > 0) Out() << "[+] Отправлено событий, накопленных без связи: " << count << "\n";
}

class LineReader {
public:
    explicit LineReader(SOCKET s) : s_(s) {}

    // 1 — строка прочитана, 0 — таймаут, -1 — соединение закрыто или ошибка
    int ReadLine(std::string& line) {
        while (true) {
            size_t pos = acc_.find('\n');
            if (pos != std::string::npos) {
                line = acc_.substr(0, pos);
                acc_.erase(0, pos + 1);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                return 1;
            }
            int n = recv(s_, buf_, sizeof(buf_), 0);
            if (n > 0) {
                acc_.append(buf_, n);
                if (acc_.size() > MAX_ACCUMULATOR_BYTES) {
                    Out() << "\n[!] ПРЕДУПРЕЖДЕНИЕ: Буфер команд переполнен, сброс!\n";
                    acc_.clear();
                }
                continue;
            }
            if (n == 0) return -1;
            int err = WSAGetLastError();
            if (err == WSAETIMEDOUT || err == WSAEWOULDBLOCK) return 0;
            return -1;
        }
    }

private:
    SOCKET s_;
    std::string acc_;
    char buf_[8192];
};

void SetRecvTimeout(SOCKET s, DWORD ms) {
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&ms, sizeof(ms));
}

// 1 — подключено и аутентифицировано, 0 — сервер недоступен, -1 — сервер отклонил секрет, -2 — сервер не подтвердил подлинность
int ConnectAndAuthenticate(LineReader*& readerOut) {
    addrinfo hints = {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* res = nullptr;
    if (getaddrinfo(g_serverHost.c_str(), SERVER_PORT, &hints, &res) != 0 || res == nullptr) return 0;

    SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s == INVALID_SOCKET) { freeaddrinfo(res); return 0; }
    if (connect(s, res->ai_addr, (int)res->ai_addrlen) == SOCKET_ERROR) {
        closesocket(s);
        freeaddrinfo(res);
        return 0;
    }
    freeaddrinfo(res);

    SetRecvTimeout(s, 5000);
    BOOL keepAlive = TRUE;
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (const char*)&keepAlive, sizeof(keepAlive));

    auto fail = [&](int code) { closesocket(s); return code; };
    auto sendAll = [&](const std::string& m) {
        size_t sent = 0;
        while (sent < m.size()) {
            int n = send(s, m.c_str() + sent, (int)(m.size() - sent), 0);
            if (n <= 0) return false;
            sent += (size_t)n;
        }
        return true;
    };

    std::string clientNonce = RandomHex(16);
    if (clientNonce.empty()) return fail(0);
    std::string hello = std::string("{\"type\": \"HELLO\", \"protocol_version\": \"") + PROTOCOL_VERSION +
                        "\", \"client_type\": \"monitor\", \"hostname\": \"" + EscapeJsonString(g_hostname) +
                        "\", \"client_nonce\": \"" + clientNonce + "\"}\n";
    if (!sendAll(hello)) return fail(0);

    LineReader* reader = new LineReader(s);
    auto failR = [&](int code) { delete reader; return fail(code); };

    std::string line;
    if (reader->ReadLine(line) != 1) return failR(0);
    std::map<std::string, JsonValue> msg;
    if (!ParseFlatJson(line, msg)) return failR(0);
    if (GetStr(msg, "type") == "AUTH_FAIL") return failR(-1);
    std::string serverNonce = GetStr(msg, "server_nonce");
    std::string serverProof = ToLowerA(GetStr(msg, "server_proof"));
    if (GetStr(msg, "type") != "CHALLENGE" || serverNonce.size() != 32) return failR(0);

    std::string expected = HmacSha256Hex(g_sharedSecret, "SERVER|" + clientNonce + "|" + serverNonce);
    if (expected.empty() || !ConstantTimeEquals(expected, serverProof)) return failR(-2);

    std::string serverVersion = GetStr(msg, "protocol_version");
    if (serverVersion != PROTOCOL_VERSION) {
        Out() << "\033[93m[!] Сервер использует протокол " << serverVersion << ", клиент — " << PROTOCOL_VERSION
              << ". Возможна несовместимость.\033[0m\n";
    }

    std::string proof = HmacSha256Hex(g_sharedSecret, "CLIENT|" + clientNonce + "|" + serverNonce);
    if (!sendAll("{\"type\": \"AUTH\", \"proof\": \"" + proof + "\"}\n")) return failR(0);

    if (reader->ReadLine(line) != 1) return failR(-1);
    msg.clear();
    if (!ParseFlatJson(line, msg) || GetStr(msg, "type") != "AUTH_OK") return failR(-1);

    {
        std::lock_guard<std::mutex> lock(g_sockMutex);
        g_clientSocket = s;
    }
    readerOut = reader;
    return 1;
}

// ---------------------------------------------------------------- команды сервера

void TerminateProcessByID(DWORD pid, const std::string& expectedSha, unsigned __int64 expectedStart) {
    if (pid <= 4) {
        Out() << "\n\033[91m[ОШИБКА]\033[0m Нельзя завершить системный процесс с PID <= 4\n";
        return;
    }
    if (pid == GetCurrentProcessId()) {
        Out() << "\n\033[91m[ОШИБКА]\033[0m Отклонено: команда пытается завершить сам агент мониторинга\n";
        return;
    }

    HANDLE hQuery = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hQuery == NULL) {
        Out() << "\n\033[91m[ОШИБКА]\033[0m Не удалось открыть процесс PID " << pid
              << " (уже завершён или нет прав)\n";
        return;
    }
    std::wstring path;
    unsigned __int64 startTime = 0;
    bool havePath = GetProcessImagePath(hQuery, path);
    bool haveStart = GetProcessStartTime(hQuery, startTime);
    CloseHandle(hQuery);

    if (!havePath) {
        Out() << "\n\033[91m[ОШИБКА]\033[0m Не удалось определить файл процесса PID " << pid
              << ", завершение отклонено\n";
        return;
    }
    if (IsProtectedImage(path)) {
        Out() << "\n\033[91m[ОШИБКА]\033[0m Процесс PID " << pid << " (" << WideToUTF8(path)
              << ") защищён от завершения (системный процесс)\n";
        return;
    }
    if (expectedStart != 0 && (!haveStart || startTime != expectedStart)) {
        Out() << "\n\033[93m[!]\033[0m PID " << pid << " уже принадлежит другому процессу, завершение отклонено\n";
        return;
    }
    if (!expectedSha.empty() && CalculateSHA256(path) != expectedSha) {
        Out() << "\n\033[93m[!]\033[0m Хэш процесса PID " << pid
              << " не совпадает с хэшем из инцидента, завершение отклонено\n";
        return;
    }

    HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (hProc != NULL && TerminateProcess(hProc, 1)) {
        Out() << "\n\033[93m[ДИРЕКТИВА АДМИНИСТРАТОРА]\033[0m Процесс PID " << pid << " ("
              << WideToUTF8(path) << ") принудительно ЗАКРЫТ!\n";
    } else {
        Out() << "\n\033[91m[ОШИБКА]\033[0m Не удалось завершить процесс PID " << pid
              << " (код ошибки " << GetLastError() << ")\n";
    }
    if (hProc != NULL) CloseHandle(hProc);
}

void HandleServerCommand(const std::string& line) {
    std::map<std::string, JsonValue> cmd;
    if (!ParseFlatJson(line, cmd)) {
        Out() << "\n[!] Получена некорректная команда от сервера, проигнорирована\n";
        return;
    }
    std::string action = GetStr(cmd, "action");
    if (action.empty()) return;  // служебные сообщения

    if (action == "KILL") {
        long long pid = 0, start = 0;
        if (!GetInt(cmd, "pid", pid) || pid <= 0 || pid > 0xFFFFFFFFLL) {
            Out() << "\n[!] Команда KILL с некорректным PID проигнорирована\n";
            return;
        }
        std::string sha = ToLowerA(GetStr(cmd, "sha256"));
        if (!sha.empty() && !IsValidSha256(sha)) sha.clear();
        GetInt(cmd, "start_time", start);
        TerminateProcessByID((DWORD)pid, sha, start > 0 ? (unsigned __int64)start : 0);
        return;
    }

    std::string h = ToLowerA(GetStr(cmd, "sha256"));
    if (!IsValidSha256(h)) {
        Out() << "\n[!] Команда " << action << " с некорректным SHA-256 проигнорирована\n";
        return;
    }

    if (action == "BLOCK_HASH") {
        std::string mode = GetStr(cmd, "mode");
        if (mode != "kill" && mode != "alert") mode = "kill";
        std::lock_guard<std::mutex> lock(g_policyMutex);
        auto it = g_blacklist.find(h);
        if (it != g_blacklist.end() && it->second == mode && g_whitelist.count(h) == 0) return;
        if (g_whitelist.erase(h)) SaveWhitelistFileLocked();
        g_blacklist[h] = mode;
        SaveBlacklistFileLocked();
        Out() << "\n\033[91m[ПОЛИТИКА БЕЗОПАСНОСТИ]\033[0m Хэш " << h.substr(0, 16)
              << "... Заблокирован! Режим: [" << (mode == "kill" ? "АВТО-ЗАКРЫТИЕ" : "ТОЛЬКО УВЕДОМЛЕНИЕ") << "]\n";
    } else if (action == "ALLOW_HASH") {
        std::lock_guard<std::mutex> lock(g_policyMutex);
        if (g_blacklist.erase(h)) SaveBlacklistFileLocked();
        if (g_whitelist.insert(h).second) {
            SaveWhitelistFileLocked();
            Out() << "\n\033[92m[ПОЛИТИКА БЕЗОПАСНОСТИ]\033[0m Хэш " << h.substr(0, 16)
                  << "... Добавлен в белый список!\n";
        }
    } else if (action == "REMOVE_HASH") {
        std::lock_guard<std::mutex> lock(g_policyMutex);
        bool changed = false;
        if (g_blacklist.erase(h)) { SaveBlacklistFileLocked(); changed = true; }
        if (g_whitelist.erase(h)) { SaveWhitelistFileLocked(); changed = true; }
        if (changed) {
            Out() << "\n\033[96m[ПОЛИТИКА БЕЗОПАСНОСТИ]\033[0m Хэш " << h.substr(0, 16)
                  << "... удалён из политики\n";
        }
    }
}

void NetworkThread() {
    bool everConnected = false;
    int attempts = 0;
    while (g_running) {
        LineReader* reader = nullptr;
        int r = ConnectAndAuthenticate(reader);
        if (r == 1) {
            attempts = 0;
            g_netState = NET_CONNECTED;
            Out() << (everConnected ? "\n[+] Связь с сервером восстановлена.\n"
                                    : "[+] Защищенный канал связи с сервером установлен (аутентификация пройдена)!\n");
            everConnected = true;
            FlushPending();

            std::string line;
            while (g_running) {
                int rr = reader->ReadLine(line);
                if (rr == 1) {
                    if (!line.empty()) HandleServerCommand(line);
                } else if (rr == -1) {
                    break;
                }
            }
            delete reader;
            CloseClientSocket();
            if (!g_running) return;
            g_netState = NET_RECONNECTING;
            Out() << "\n\033[91m[!] РАЗРЫВ СВЯЗИ с сервером. Переподключение... "
                  << "(события сохраняются и будут отправлены позже)\033[0m\n";
            continue;
        }
        if (r == -1) {
            Out() << "\n\033[91m[!] Сервер отклонил подключение: неверный общий секрет.\033[0m\n"
                  << "    Секрет должен совпадать с сервером: переменная HIDS_SECRET или файл hids_secret.key\n";
            g_netState = NET_AUTH_FAILED;
            return;
        }
        if (r == -2) {
            Out() << "\n\033[91m[!] Сервер не подтвердил знание секрета. Возможна подмена сервера!\033[0m\n";
            g_netState = NET_AUTH_FAILED;
            return;
        }
        attempts++;
        if (!everConnected && attempts >= MAX_CONNECT_ATTEMPTS) {
            Out() << "\n[!] ОШИБКА: Не удалось подключиться к серверу после " << MAX_CONNECT_ATTEMPTS << " попыток.\n"
                  << "    Проверьте, что agent.py запущен и доступен по адресу "
                  << g_serverHost << ":" << SERVER_PORT << "\n";
            g_netState = NET_GAVE_UP;
            return;
        }
        for (int i = 0; i < 20 && g_running; i++) Sleep(100);
    }
}

// ---------------------------------------------------------------- события

std::string BuildProcessEvent(const char* eventType, DWORD pid, unsigned __int64 startTime,
                              const std::wstring& procName, const std::string& hash,
                              const std::wstring& path, const std::string& risk, int instances = 0) {
    std::ostringstream json;
    json << "{"
         << "\"event_type\": \"" << eventType << "\", "
         << "\"hostname\": \"" << EscapeJsonString(g_hostname) << "\", "
         << "\"pid\": " << pid << ", "
         << "\"start_time\": " << startTime << ", "
         << "\"name\": \"" << EscapeJsonString(WideToUTF8(procName)) << "\", "
         << "\"path\": \"" << EscapeJsonString(WideToUTF8(path)) << "\", "
         << "\"sha256\": \"" << hash << "\", "
         << "\"risk\": \"" << risk << "\"";
    if (instances > 0) json << ", \"pre_existing\": true, \"instances\": " << instances;
    json << "}\n";
    return json.str();
}

void SendAlert(DWORD pid, unsigned __int64 startTime, const std::wstring& procName, const std::string& hash,
               const std::wstring& path, const std::string& risk) {
    SendMessageLine(BuildProcessEvent("PROCESS_ANOMALY", pid, startTime, procName, hash, path, risk));
}

// Авто-блокировка по чёрному списку. Возвращает итоговый risk для события.
std::string ApplyKillPolicy(HANDLE hQuery, DWORD pid, const std::wstring& name, const std::string& sha256,
                            const std::wstring& fullPath) {
    if (IsProtectedImage(fullPath)) {
        Out() << "\n\033[93m[!] Хэш в чёрном списке, но процесс системный и защищён от закрытия:\033[0m "
              << WideToUTF8(name) << " (PID: " << pid << ")\n";
        return "BLOCKED_ALERT_ONLY";
    }
    (void)hQuery;
    HANDLE hTerm = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    bool killed = hTerm != NULL && TerminateProcess(hTerm, 1);
    if (hTerm != NULL) CloseHandle(hTerm);
    Out() << "\n\033[91m[АВТО-БЛОКИРОВКА (KILL)]\033[0m Процесс: " << WideToUTF8(name) << " (PID: " << pid << ")"
          << (killed ? "" : " — НЕ УДАЛОСЬ ЗАКРЫТЬ (нет прав?)") << "\n"
          << "    Хэш SHA-256: " << sha256 << "\n"
          << "    Путь: " << WideToUTF8(fullPath) << "\n";
    return killed ? "BLOCKED_TERMINATED" : "BLOCKED_ALERT_ONLY";
}

// ---------------------------------------------------------------- завершение

BOOL WINAPI ConsoleCtrlHandler(DWORD dwCtrlType) {
    switch (dwCtrlType) {
        case CTRL_C_EVENT:
        case CTRL_BREAK_EVENT:
        case CTRL_CLOSE_EVENT:
            Out() << "\n\n[*] Получен сигнал завершения, корректное отключение...\n";
            g_running = false;
            CloseClientSocket();
            Sleep(dwCtrlType == CTRL_CLOSE_EVENT ? 1500 : 300);
            return TRUE;
        default:
            return FALSE;
    }
}

void SleepInterruptible(DWORD ms) {
    for (DWORD waited = 0; waited < ms && g_running; waited += 100) Sleep(100);
}

void PrintUsage() {
    std::cout << "Использование: monitor.exe [SERVER_IP] [--interval МС] [--yes]\n"
              << "  SERVER_IP      адрес сервера (по умолчанию " << DEFAULT_SERVER_IP << ", или переменная HIDS_SERVER)\n"
              << "  --interval МС  период сканирования процессов, 500..60000 мс (по умолчанию 2500,\n"
              << "                 или переменная HIDS_SCAN_INTERVAL_MS)\n"
              << "  --yes          не спрашивать подтверждение при запуске без прав администратора\n"
              << "Общий секрет: переменная HIDS_SECRET или файл hids_secret.key рядом с monitor.exe\n";
}

bool ParseInterval(const std::string& s, DWORD& out) {
    if (s.empty() || s.size() > 6 || s.find_first_not_of("0123456789") != std::string::npos) return false;
    unsigned long v = std::stoul(s);
    if (v < 500 || v > 60000) return false;
    out = (DWORD)v;
    return true;
}

// ---------------------------------------------------------------- main

struct BaselineEntry {
    DWORD pid;
    unsigned __int64 startTime;
    std::wstring name;
    std::wstring path;
    int count;
};

int main(int argc, char* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (GetConsoleMode(hOut, &mode)) SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);

    g_hostname = GetLocalHostName();
    g_baseDir = GetExeDir();
    g_whitelistFile = g_baseDir / L"whitelist.json";
    g_blacklistFile = g_baseDir / L"blacklist.json";

    char* env = nullptr;
    size_t envLen = 0;
    if (_dupenv_s(&env, &envLen, "HIDS_SERVER") == 0 && env != nullptr) {
        if (*env) g_serverHost = env;
        free(env);
    }
    env = nullptr;
    if (_dupenv_s(&env, &envLen, "HIDS_SCAN_INTERVAL_MS") == 0 && env != nullptr) {
        if (*env && !ParseInterval(env, g_scanIntervalMs)) {
            std::cout << "[!] HIDS_SCAN_INTERVAL_MS некорректна, используется " << g_scanIntervalMs << " мс\n";
        }
        free(env);
    }

    bool assumeYes = false;
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h" || arg == "/?") { PrintUsage(); return 0; }
        if (arg == "--yes" || arg == "-y") { assumeYes = true; continue; }
        if (arg == "--interval" && i + 1 < argc) {
            if (!ParseInterval(argv[++i], g_scanIntervalMs)) {
                std::cout << "[!] Интервал должен быть числом от 500 до 60000 мс\n";
                return 1;
            }
            continue;
        }
        if (!arg.empty() && arg[0] != '-') { g_serverHost = arg; continue; }
        std::cout << "[!] Неизвестный параметр: " << arg << "\n";
        PrintUsage();
        return 1;
    }

    std::cout << "====================================================\n";
    std::cout << "  [HIDS/EDR ENDPOINT AGENT] Хост: " << g_hostname << "\n";
    std::cout << "  Сервер управления: " << g_serverHost << ":" << SERVER_PORT << "\n";
    std::cout << "  Протокол: " << PROTOCOL_VERSION << " | Интервал сканирования: " << g_scanIntervalMs << " мс\n";
    std::cout << "====================================================\n";

    if (!IsRunAsAdministrator()) {
        std::cout << "\n\033[91m════════════════════════════════════════════════════════\033[0m\n"
                  << "\033[91m  ВНИМАНИЕ: Программа запущена БЕЗ прав администратора!\033[0m\n\n"
                  << "  Многие функции будут недоступны:\n"
                  << "    • Проверка системных процессов и процессов других пользователей\n"
                  << "    • Завершение чужих процессов\n"
                  << "    • Чтение путей некоторых программ\n\n"
                  << "  Рекомендуется перезапустить с правами администратора.\n";
        if (!assumeYes) {
            std::cout << "  Продолжить в ограниченном режиме? (y/n): " << std::flush;
            std::string choice;
            std::getline(std::cin, choice);
            if (choice != "y" && choice != "Y") return 1;
        }
        std::cout << "  Работа в ограниченном режиме...\n"
                  << "\033[91m════════════════════════════════════════════════════════\033[0m\n\n";
    }

    g_sharedSecret = LoadSharedSecret();
    if (g_sharedSecret.size() < 16) {
        std::cout << "\033[91m[!] Не найден общий секрет (минимум 16 символов).\033[0m\n"
                  << "    Скопируйте файл hids_secret.key с сервера в " << g_baseDir.u8string() << "\n"
                  << "    или задайте переменную окружения HIDS_SECRET (такую же, как на сервере).\n";
        return 1;
    }

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) return 1;
    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    LoadWhitelistFile();
    LoadBlacklistFile();
    {
        std::lock_guard<std::mutex> lock(g_policyMutex);
        std::cout << "[+] Загружено доверенных эталонных хэшей: " << g_whitelist.size()
                  << " | заблокированных: " << g_blacklist.size() << "\n";
    }

    std::cout << "[*] Подключение к центральному серверу безопасности...\n";
    std::thread network(NetworkThread);
    while (g_running && g_netState == NET_CONNECTING) Sleep(100);
    if (g_netState == NET_AUTH_FAILED || g_netState == NET_GAVE_UP || !g_running) {
        g_running = false;
        network.join();
        CloseClientSocket();
        WSACleanup();
        return 1;
    }
    Sleep(300);  // дать серверу прислать актуальную политику

    std::set<std::pair<DWORD, unsigned __int64>> inspectedProcesses;
    std::set<std::wstring> hashWarned;
    bool isFirstScan = true;
    DWORD selfPid = GetCurrentProcessId();
    ULONGLONG lastHeartbeat = GetTickCount64();

    std::cout << "[*] Снятие базового снимка текущих процессов системы...\n";

    while (g_running) {
        if (g_netState == NET_AUTH_FAILED) break;

        std::set<DWORD> alivePids;
        std::map<std::string, BaselineEntry> baseline;
        int baselineAllowed = 0;

        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe32;
            pe32.dwSize = sizeof(PROCESSENTRY32W);

            if (Process32FirstW(hSnapshot, &pe32)) {
                do {
                    DWORD pid = pe32.th32ProcessID;
                    if (pid <= 4) continue;
                    alivePids.insert(pid);
                    if (pid == selfPid) continue;

                    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
                    if (hProcess == NULL) continue;

                    unsigned __int64 startTime = 0;
                    if (!GetProcessStartTime(hProcess, startTime)) {
                        CloseHandle(hProcess);  // без времени запуска процесс нельзя надёжно отличить от другого с тем же PID
                        continue;
                    }

                    std::pair<DWORD, unsigned __int64> procIdPair = {pid, startTime};
                    if (inspectedProcesses.count(procIdPair) != 0) {
                        CloseHandle(hProcess);
                        continue;
                    }
                    inspectedProcesses.insert(procIdPair);

                    std::wstring fullPath;
                    if (!GetProcessImagePath(hProcess, fullPath)) {
                        CloseHandle(hProcess);
                        continue;
                    }

                    std::string sha256 = CalculateSHA256(fullPath);
                    if (sha256.length() != 64) {
                        // Предупреждать один раз на файл, чтобы не засорять консоль
                        if (hashWarned.insert(ToLowerW(fullPath)).second) {
                            Out() << "\n[!] ПРЕДУПРЕЖДЕНИЕ: "
                                  << (sha256.empty() ? "не удалось прочитать файл для хэша" : "получен неполный хэш")
                                  << " для " << WideToUTF8(pe32.szExeFile) << " (PID: " << pid << ", длина: "
                                  << sha256.length() << "), процесс пропущен\n"
                                  << "    Путь: " << WideToUTF8(fullPath) << "\n";
                        }
                        CloseHandle(hProcess);
                        continue;
                    }

                    bool isAllowed = false;
                    std::string blockPolicy;
                    {
                        std::lock_guard<std::mutex> lock(g_policyMutex);
                        if (g_whitelist.count(sha256)) {
                            isAllowed = true;
                        } else {
                            auto it = g_blacklist.find(sha256);
                            if (it != g_blacklist.end()) blockPolicy = it->second;
                        }
                    }

                    if (isAllowed) {
                        if (isFirstScan) baselineAllowed++;
                        CloseHandle(hProcess);
                        continue;
                    }

                    if (blockPolicy == "kill") {
                        std::string risk = ApplyKillPolicy(hProcess, pid, pe32.szExeFile, sha256, fullPath);
                        SendAlert(pid, startTime, pe32.szExeFile, sha256, fullPath, risk);
                    } else if (blockPolicy == "alert") {
                        Out() << "\n\033[93m[НАДЗОР (ALERT ONLY)]\033[0m Запущен: "
                              << WideToUTF8(pe32.szExeFile) << " (PID: " << pid << ")\n"
                              << "    Хэш SHA-256: " << sha256 << "\n"
                              << "    Путь: " << WideToUTF8(fullPath) << "\n";
                        SendAlert(pid, startTime, pe32.szExeFile, sha256, fullPath, "BLOCKED_ALERT_ONLY");
                    } else if (isFirstScan) {
                        auto it = baseline.find(sha256);
                        if (it == baseline.end()) {
                            baseline[sha256] = {pid, startTime, pe32.szExeFile, fullPath, 1};
                        } else {
                            it->second.count++;
                        }
                    } else {
                        std::string risk = EvaluateRiskLevel(fullPath);
                        Out() << "\n[" << risk << "] Несанкционированный процесс: "
                              << WideToUTF8(pe32.szExeFile) << " (PID: " << pid << ")\n"
                              << "    Хэш SHA-256: " << sha256 << "\n"
                              << "    Путь: " << WideToUTF8(fullPath) << "\n";
                        SendAlert(pid, startTime, pe32.szExeFile, sha256, fullPath, risk);
                    }
                    CloseHandle(hProcess);
                } while (g_running && Process32NextW(hSnapshot, &pe32));
            }
            CloseHandle(hSnapshot);

            // Забыть завершившиеся процессы, чтобы множество не росло бесконечно
            for (auto it = inspectedProcesses.begin(); it != inspectedProcesses.end();) {
                if (alivePids.count(it->first) == 0) it = inspectedProcesses.erase(it);
                else ++it;
            }
        }

        if (isFirstScan && g_running) {
            isFirstScan = false;
            for (const auto& kv : baseline) {
                const BaselineEntry& e = kv.second;
                SendMessageLine(BuildProcessEvent("PROCESS_BASELINE", e.pid, e.startTime, e.name, kv.first, e.path,
                                                  EvaluateRiskLevel(e.path), e.count));
            }
            std::cout << "[+] Фоновые процессы зафиксированы (" << inspectedProcesses.size() << " шт).\n";
            std::cout << "[i] Доверенных: " << baselineAllowed << " | неизвестных программ в базовом снимке: "
                      << baseline.size() << " (отправлены на сервер как PROCESS_BASELINE)\n";
            std::cout << "[+] СИСТЕМА НА БОЕВОМ ДЕЖУРСТВЕ. Ожидание запуска новых программ...\n\n";
        }

        if (GetTickCount64() - lastHeartbeat >= HEARTBEAT_INTERVAL_MS) {
            lastHeartbeat = GetTickCount64();
            SendMessageLine("{\"type\": \"PING\"}\n", false);
        }

        SleepInterruptible(g_scanIntervalMs);
    }

    g_running = false;
    std::cout << "\n[*] Завершение работы...\n";
    CloseClientSocket();
    network.join();
    WSACleanup();
    std::cout << "[+] Отключение завершено.\n";
    return g_netState == NET_AUTH_FAILED ? 1 : 0;
}
