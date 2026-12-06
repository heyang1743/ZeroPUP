#include "core/security/tamper_auth.h"
#include "common/logger.h"
#include "common/minijson.h"
#include "common/paths.h"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cmath>
#include <cstring>

namespace zeropup {

namespace {

// Minimal 5x7 crisp bitmap glyphs for digits '0'..'9' (bit 4 = leftmost, bit 0 = rightmost)
constexpr uint8_t kDigitGlyphs[10][7] = {
    { 0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E }, // 0
    { 0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E }, // 1
    { 0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F }, // 2
    { 0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E }, // 3
    { 0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02 }, // 4
    { 0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E }, // 5
    { 0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E }, // 6
    { 0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08 }, // 7
    { 0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E }, // 8
    { 0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C }, // 9
};

struct Rgb {
    uint8_t r;
    uint8_t g;
    uint8_t b;
};

constexpr Rgb kInkPalette[] = {
    { 0xF8, 0xFA, 0xFC }, // bright white-slate
    { 0x38, 0xBD, 0xF8 }, // sky cyan
    { 0x34, 0xD3, 0x99 }, // emerald mint
    { 0xFB, 0xBF, 0x24 }, // warm amber
    { 0xA7, 0x8B, 0xFA }, // soft violet
};

void blendPixel(std::vector<uint8_t> &rgba, int w, int h, int x, int y,
        uint8_t r, uint8_t g, uint8_t b, uint8_t a)
{
    if (x < 0 || y < 0 || x >= w || y >= h) return;
    size_t idx = static_cast<size_t>((y * w + x) * 4);
    if (a == 255) {
        rgba[idx + 0] = r;
        rgba[idx + 1] = g;
        rgba[idx + 2] = b;
        rgba[idx + 3] = 255;
    } else {
        uint32_t alpha = a;
        uint32_t inv = 255 - alpha;
        rgba[idx + 0] = static_cast<uint8_t>((r * alpha + rgba[idx + 0] * inv) / 255);
        rgba[idx + 1] = static_cast<uint8_t>((g * alpha + rgba[idx + 1] * inv) / 255);
        rgba[idx + 2] = static_cast<uint8_t>((b * alpha + rgba[idx + 2] * inv) / 255);
        rgba[idx + 3] = 255;
    }
}

void drawLine(std::vector<uint8_t> &rgba, int w, int h, int x0, int y0, int x1, int y1,
        Rgb color, uint8_t alpha)
{
    int dx = std::abs(x1 - x0);
    int sx = x0 < x1 ? 1 : -1;
    int dy = -std::abs(y1 - y0);
    int sy = y0 < y1 ? 1 : -1;
    int err = dx + dy;
    while (true) {
        blendPixel(rgba, w, h, x0, y0, color.r, color.g, color.b, alpha);
        blendPixel(rgba, w, h, x0, y0 + 1, color.r, color.g, color.b, static_cast<uint8_t>(alpha / 2));
        if (x0 == x1 && y0 == y1) break;
        int e2 = 2 * err;
        if (e2 >= dy) { err += dy; x0 += sx; }
        if (e2 <= dx) { err += dx; y0 += sy; }
    }
}

uint32_t nextRandU32(uint32_t &state)
{
    // xorshift32 seeded from CNG BCryptGenRandom for fast local drawing jitter
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

} // namespace

uint64_t TamperAuth::defaultNowMs()
{
    return GetTickCount64();
}

bool TamperAuth::isWindowsSafeMode()
{
    return GetSystemMetrics(SM_CLEANBOOT) != 0;
}

bool TamperAuth::constantTimeEqualsBytes(const uint8_t *a, const uint8_t *b, size_t len)
{
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

bool TamperAuth::constantTimeEquals(const std::string &a, const std::string &b)
{
    const size_t maxLen = std::max(a.size(), b.size());
    volatile uint32_t diff = static_cast<uint32_t>(a.size() ^ b.size());
    for (size_t i = 0; i < maxLen; ++i) {
        uint8_t ca = i < a.size() ? static_cast<uint8_t>(a[i]) : 0;
        uint8_t cb = i < b.size() ? static_cast<uint8_t>(b[i]) : 0;
        diff |= static_cast<uint32_t>(ca ^ cb);
    }
    return diff == 0;
}

bool TamperAuth::generateRandomBytes(uint8_t *buf, size_t len)
{
    if (!buf || len == 0) return false;
    return BCryptGenRandom(nullptr, buf, static_cast<ULONG>(len),
                   BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

std::string TamperAuth::bytesToHex(const uint8_t *buf, size_t len)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(buf[i] >> 4) & 0x0F]);
        out.push_back(kHex[buf[i] & 0x0F]);
    }
    return out;
}

bool TamperAuth::hexToBytes(const std::string &hex, std::vector<uint8_t> &out)
{
    if ((hex.size() & 1U) != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = nibble(hex[i]);
        int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::string TamperAuth::base64Encode(const uint8_t *data, size_t len)
{
    static constexpr char kTbl[] =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTbl[(v >> 18) & 0x3F]);
        out.push_back(kTbl[(v >> 12) & 0x3F]);
        out.push_back((i + 1 < len) ? kTbl[(v >> 6) & 0x3F] : '=');
        out.push_back((i + 2 < len) ? kTbl[v & 0x3F] : '=');
    }
    return out;
}

bool TamperAuth::base64Decode(const std::string &b64, std::vector<uint8_t> &out)
{
    auto val = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    out.clear();
    out.reserve((b64.size() * 3) / 4);
    uint32_t buf = 0;
    int bits = 0;
    for (unsigned char c : b64) {
        if (c == '=' || c == '\r' || c == '\n' || c == ' ') continue;
        int v = val(c);
        if (v < 0) return false;
        buf = (buf << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFF));
        }
    }
    return true;
}

bool TamperAuth::derivePbkdf2Sha256(const std::string &pin,
        const std::vector<uint8_t> &salt, uint32_t iterations,
        std::vector<uint8_t> &outKey32)
{
    if (salt.empty() || iterations < 10000) return false;
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM,
            nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (st != 0 || !hAlg) return false;

    outKey32.assign(32, 0);
    st = BCryptDeriveKeyPBKDF2(
            hAlg,
            reinterpret_cast<PUCHAR>(const_cast<char *>(pin.data())),
            static_cast<ULONG>(pin.size()),
            const_cast<PUCHAR>(salt.data()),
            static_cast<ULONG>(salt.size()),
            static_cast<ULONGLONG>(iterations),
            outKey32.data(),
            static_cast<ULONG>(outKey32.size()),
            0);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return st == 0;
}

std::vector<uint8_t> TamperAuth::renderChallengeRgba(const std::string &code)
{
    const int w = kChallengeWidth;
    const int h = kChallengeHeight;
    std::vector<uint8_t> rgba(static_cast<size_t>(w * h * 4), 255);

    uint32_t rng = 0x5A3F9C1DU;
    generateRandomBytes(reinterpret_cast<uint8_t *>(&rng), sizeof(rng));
    if (rng == 0) rng = 0xA51F3E77U;

    // 1. Subtle dark-slate gradient background with light texture
    for (int y = 0; y < h; ++y) {
        for (int x = 0; x < w; ++x) {
            uint8_t r = static_cast<uint8_t>(18 + (x * 14) / w);
            uint8_t g = static_cast<uint8_t>(24 + (y * 16) / h);
            uint8_t b = static_cast<uint8_t>(36 + ((x + y) * 18) / (w + h));
            if (((x + y) % 16) == 0) {
                r = static_cast<uint8_t>(std::min(255, r + 8));
                g = static_cast<uint8_t>(std::min(255, g + 8));
                b = static_cast<uint8_t>(std::min(255, b + 12));
            }
            blendPixel(rgba, w, h, x, y, r, g, b, 255);
        }
    }

    // 2. Background faint interference lines
    for (int i = 0; i < 3; ++i) {
        int y0 = static_cast<int>(nextRandU32(rng) % static_cast<uint32_t>(h));
        int y1 = static_cast<int>(nextRandU32(rng) % static_cast<uint32_t>(h));
        Rgb lc = kInkPalette[nextRandU32(rng) % (sizeof(kInkPalette) / sizeof(kInkPalette[0]))];
        drawLine(rgba, w, h, 4, y0, w - 5, y1, lc, 72);
    }

    // 3. Draw 6 distorted high-contrast digits
    const int count = static_cast<int>(code.size());
    const int cellW = (w - 20) / std::max(1, count);
    for (int idx = 0; idx < count; ++idx) {
        char ch = code[static_cast<size_t>(idx)];
        if (ch < '0' || ch > '9') continue;
        const uint8_t *glyph = kDigitGlyphs[ch - '0'];

        const int scaleX = 4;
        const int scaleY = 4;
        const int jitterX = static_cast<int>(nextRandU32(rng) % 5U) - 2;
        const int jitterY = static_cast<int>(nextRandU32(rng) % 11U) - 5;
        const double shear = (static_cast<int>(nextRandU32(rng) % 9U) - 4) * 0.045;
        const int baseX = 12 + idx * cellW + (cellW - 5 * scaleX) / 2 + jitterX;
        const int baseY = (h - 7 * scaleY) / 2 + jitterY;
        const Rgb ink = kInkPalette[nextRandU32(rng) % (sizeof(kInkPalette) / sizeof(kInkPalette[0]))];

        for (int gy = 0; gy < 7; ++gy) {
            for (int gx = 0; gx < 5; ++gx) {
                if ((glyph[gy] & (1U << (4 - gx))) == 0) continue;
                for (int sy = 0; sy < scaleY; ++sy) {
                    int py = baseY + gy * scaleY + sy;
                    int shearPx = static_cast<int>(std::lround((py - h / 2) * shear));
                    for (int sx = 0; sx < scaleX; ++sx) {
                        int px = baseX + gx * scaleX + sx + shearPx;
                        blendPixel(rgba, w, h, px, py, ink.r, ink.g, ink.b, 255);
                    }
                }
            }
        }
    }

    // 4. Foreground subtle crossing line + scattered noise dots
    {
        int y0 = 10 + static_cast<int>(nextRandU32(rng) % static_cast<uint32_t>(h - 20));
        int y1 = 10 + static_cast<int>(nextRandU32(rng) % static_cast<uint32_t>(h - 20));
        drawLine(rgba, w, h, 8, y0, w - 9, y1, { 0x94, 0xA3, 0xB8 }, 95);
    }
    for (int n = 0; n < 95; ++n) {
        int nx = static_cast<int>(nextRandU32(rng) % static_cast<uint32_t>(w));
        int ny = static_cast<int>(nextRandU32(rng) % static_cast<uint32_t>(h));
        Rgb dc = kInkPalette[nextRandU32(rng) % (sizeof(kInkPalette) / sizeof(kInkPalette[0]))];
        blendPixel(rgba, w, h, nx, ny, dc.r, dc.g, dc.b, 110);
    }

    return rgba;
}

bool TamperAuth::load(const std::wstring &filePath)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_filePath = filePath;
    m_pinConfigured = false;
    m_salt.clear();
    m_hash.clear();
    m_iterations = kPbkdf2Iterations;

    std::string text;
    if (!readFileUtf8(filePath, text) || text.empty()) {
        return true; // No PIN configured yet (valid default state)
    }

    minijson::Value root;
    if (!minijson::parse(text, root) || !root.isObject()) {
        logWarn("TamperAuth", "Failed to parse tamper_auth.json; treating PIN as unconfigured");
        return false;
    }

    if (!root.get("enabled").asBool(false)) {
        return true;
    }

    std::vector<uint8_t> salt, hash;
    const uint32_t iters = static_cast<uint32_t>(root.get("iterations").asInt64(kPbkdf2Iterations));
    if (hexToBytes(root.get("salt_hex").asString(), salt)
            && hexToBytes(root.get("hash_hex").asString(), hash)
            && salt.size() >= 16 && hash.size() == 32 && iters >= 10000) {
        m_pinConfigured = true;
        m_iterations = iters;
        m_salt = std::move(salt);
        m_hash = std::move(hash);
        return true;
    }

    logWarn("TamperAuth", "Malformed PIN entry in tamper_auth.json");
    return false;
}

bool TamperAuth::hasPin() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_pinConfigured;
}

TamperAuthStatus TamperAuth::status(uint64_t nowMs) const
{
    if (nowMs == 0) nowMs = defaultNowMs();
    std::lock_guard<std::mutex> lock(m_mutex);
    TamperAuthStatus st;
    st.pinConfigured = m_pinConfigured;
    if (m_lockoutUntilMs > nowMs) {
        st.lockoutRemainingSec = static_cast<int>((m_lockoutUntilMs - nowMs + 999) / 1000);
    }
    return st;
}

void TamperAuth::pruneLocked(uint64_t nowMs)
{
    m_challenges.erase(
            std::remove_if(m_challenges.begin(), m_challenges.end(),
                    [nowMs](const PendingChallenge &c) { return nowMs >= c.expiresAtMs; }),
            m_challenges.end());
    m_tickets.erase(
            std::remove_if(m_tickets.begin(), m_tickets.end(),
                    [nowMs](const ActiveTicket &t) { return nowMs >= t.expiresAtMs; }),
            m_tickets.end());
}

ChallengePayload TamperAuth::requestChallenge(const std::string &action,
        uint64_t nowMs, std::string *outDebugCode)
{
    if (nowMs == 0) nowMs = defaultNowMs();
    std::lock_guard<std::mutex> lock(m_mutex);
    pruneLocked(nowMs);

    ChallengePayload out;
    out.width = kChallengeWidth;
    out.height = kChallengeHeight;
    out.pinRequired = m_pinConfigured;

    if (m_lockoutUntilMs > nowMs) {
        out.blockedByLockout = true;
        out.lockoutRemainingSec = static_cast<int>((m_lockoutUntilMs - nowMs + 999) / 1000);
        out.error = "Too many failed verification attempts. Try again in "
                + std::to_string(out.lockoutRemainingSec) + "s.";
        return out;
    }

    // Rejection-sampled unbiased 6-digit code in [000000, 999999]
    uint32_t num = 0;
    constexpr uint32_t kBound = 1000000U;
    constexpr uint32_t kLimit = (0xFFFFFFFFU / kBound) * kBound;
    do {
        if (!generateRandomBytes(reinterpret_cast<uint8_t *>(&num), sizeof(num))) {
            out.error = "CNG random generation failed";
            return out;
        }
    } while (num >= kLimit);
    num %= kBound;

    char codeBuf[8] = {};
    snprintf(codeBuf, sizeof(codeBuf), "%06u", num);
    std::string code(codeBuf);

    uint8_t idRaw[16] = {};
    if (!generateRandomBytes(idRaw, sizeof(idRaw))) {
        out.error = "CNG challenge ID generation failed";
        return out;
    }
    std::string id = bytesToHex(idRaw, sizeof(idRaw));

    if (m_challenges.size() >= 8) {
        m_challenges.erase(m_challenges.begin());
    }
    m_challenges.push_back(PendingChallenge {
        id, code, action, nowMs + kChallengeTtlMs
    });

    auto rgba = renderChallengeRgba(code);
    out.challengeId = id;
    out.rgbaBase64 = base64Encode(rgba.data(), rgba.size());
    out.expiresInSec = static_cast<int>(kChallengeTtlMs / 1000ULL);
    if (outDebugCode) {
        *outDebugCode = code;
    }
    return out;
}

bool TamperAuth::verifyPinLocked(const std::string &pin) const
{
    if (!m_pinConfigured) return true;
    if (pin.empty() || m_salt.empty() || m_hash.size() != 32) return false;
    std::vector<uint8_t> derived;
    if (!derivePbkdf2Sha256(pin, m_salt, m_iterations, derived) || derived.size() != 32) {
        return false;
    }
    return constantTimeEqualsBytes(derived.data(), m_hash.data(), 32);
}

bool TamperAuth::verifyPin(const std::string &pin) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return verifyPinLocked(pin);
}

ChallengeVerifyResult TamperAuth::verifyChallenge(const std::string &challengeId,
        const std::string &code,
        const std::string &pin,
        const std::string &expectedAction,
        uint64_t nowMs)
{
    if (nowMs == 0) nowMs = defaultNowMs();
    std::lock_guard<std::mutex> lock(m_mutex);
    pruneLocked(nowMs);

    ChallengeVerifyResult res;
    if (m_lockoutUntilMs > nowMs) {
        res.lockoutRemainingSec = static_cast<int>((m_lockoutUntilMs - nowMs + 999) / 1000);
        res.error = "Verification locked for " + std::to_string(res.lockoutRemainingSec) + "s due to repeated failures";
        return res;
    }

    auto recordFailure = [&](const std::string &reason) {
        res.ok = false;
        res.error = reason;
        ++m_failedStreak;
        if (m_failedStreak >= kMaxFailedAttempts) {
            m_failedStreak = 0;
            m_lockoutUntilMs = nowMs + kLockoutMs;
            res.lockoutRemainingSec = static_cast<int>(kLockoutMs / 1000ULL);
            res.bruteforceTriggered = true;
            res.error = "Too many failed verification attempts; locked for 30s";
        }
    };

    auto it = std::find_if(m_challenges.begin(), m_challenges.end(),
            [&](const PendingChallenge &c) { return constantTimeEquals(c.id, challengeId); });
    if (it == m_challenges.end()) {
        recordFailure("Challenge expired or invalid; please refresh and try again");
        return res;
    }

    // Strict single-use: consume immediately before checking!
    PendingChallenge ch = std::move(*it);
    m_challenges.erase(it);

    if (nowMs >= ch.expiresAtMs) {
        recordFailure("Challenge expired; please refresh and try again");
        return res;
    }
    if (!expectedAction.empty() && ch.action != expectedAction) {
        recordFailure("Challenge action scope mismatch");
        return res;
    }

    // Trim whitespace from user code input
    std::string trimmedCode;
    for (char c : code) {
        if (c >= '0' && c <= '9') trimmedCode.push_back(c);
    }

    const bool codeOk = constantTimeEquals(trimmedCode, ch.code);
    const bool pinOk = verifyPinLocked(pin);
    if (!codeOk || !pinOk) {
        if (!codeOk && m_pinConfigured && !pinOk) {
            recordFailure("Incorrect verification code and maintenance PIN");
        } else if (!codeOk) {
            recordFailure("Incorrect 6-digit verification code");
        } else {
            recordFailure("Incorrect maintenance PIN");
        }
        return res;
    }

    // Passed! Reset streak and issue single-use maintenance ticket
    m_failedStreak = 0;
    uint8_t tokRaw[16] = {};
    if (!generateRandomBytes(tokRaw, sizeof(tokRaw))) {
        res.ok = false;
        res.error = "Failed to generate maintenance ticket";
        return res;
    }
    std::string token = bytesToHex(tokRaw, sizeof(tokRaw));
    if (m_tickets.size() >= 16) {
        m_tickets.erase(m_tickets.begin());
    }
    m_tickets.push_back(ActiveTicket {
        token, ch.action, nowMs + kTicketTtlMs
    });

    res.ok = true;
    res.ticket = std::move(token);
    res.ticketExpiresInSec = static_cast<int>(kTicketTtlMs / 1000ULL);
    return res;
}

bool TamperAuth::consumeTicket(const std::string &ticket,
        const std::string &expectedScope,
        uint64_t nowMs)
{
    if (ticket.empty()) return false;
    if (nowMs == 0) nowMs = defaultNowMs();
    std::lock_guard<std::mutex> lock(m_mutex);
    pruneLocked(nowMs);

    for (auto it = m_tickets.begin(); it != m_tickets.end(); ++it) {
        if (constantTimeEquals(it->token, ticket)) {
            const bool scopeMatch = expectedScope.empty()
                    || it->scope == expectedScope
                    || it->scope == "maintenance_all";
            const bool alive = nowMs < it->expiresAtMs;
            if (scopeMatch && alive) {
                m_tickets.erase(it);
                return true;
            }
            return false;
        }
    }
    return false;
}

bool TamperAuth::saveLocked(std::string *outError) const
{
    if (m_filePath.empty()) return true;
    minijson::Value root = minijson::Value::object();
    root.set("version", 1);
    root.set("enabled", m_pinConfigured);
    if (m_pinConfigured) {
        root.set("kdf", "PBKDF2-HMAC-SHA256");
        root.set("iterations", static_cast<int64_t>(m_iterations));
        root.set("salt_hex", bytesToHex(m_salt.data(), m_salt.size()));
        root.set("hash_hex", bytesToHex(m_hash.data(), m_hash.size()));
    }
    if (!writeFileUtf8Atomic(m_filePath, root.dump())) {
        if (outError) *outError = "Failed to persist tamper_auth.json";
        return false;
    }
    return true;
}

bool TamperAuth::setPin(const std::string &newPin, std::string &outError)
{
    if (newPin.size() < 4 || newPin.size() > 32) {
        outError = "Maintenance PIN must be 4 to 32 characters";
        return false;
    }
    std::vector<uint8_t> salt(16, 0);
    if (!generateRandomBytes(salt.data(), salt.size())) {
        outError = "CNG random salt generation failed";
        return false;
    }
    std::vector<uint8_t> hash;
    if (!derivePbkdf2Sha256(newPin, salt, kPbkdf2Iterations, hash)) {
        outError = "PBKDF2-HMAC-SHA256 derivation failed";
        return false;
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    m_pinConfigured = true;
    m_iterations = kPbkdf2Iterations;
    m_salt = std::move(salt);
    m_hash = std::move(hash);
    return saveLocked(&outError);
}

bool TamperAuth::clearPin(std::string &outError)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_pinConfigured = false;
    m_salt.clear();
    m_hash.clear();
    return saveLocked(&outError);
}

} // namespace zeropup
