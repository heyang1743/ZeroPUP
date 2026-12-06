#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace zeropup {

struct ChallengePayload {
    std::string challengeId;
    int width = 192;
    int height = 56;
    std::string rgbaBase64;
    int expiresInSec = 60;
    bool pinRequired = false;
    int lockoutRemainingSec = 0;
    bool blockedByLockout = false;
    std::string error;
};

struct ChallengeVerifyResult {
    bool ok = false;
    std::string ticket;
    int ticketExpiresInSec = 0;
    int lockoutRemainingSec = 0;
    bool bruteforceTriggered = false;
    std::string error;
};

struct TamperAuthStatus {
    bool pinConfigured = false;
    int lockoutRemainingSec = 0;
};

// Zero-trust challenge-response & optional PBKDF2-HMAC-SHA256 Tamper PIN engine.
// Runs inside LocalSystem ZeroPUPGuardSvc: plaintext 6-digit challenge codes NEVER
// leave service memory — only server-rendered noisy RGBA bitmaps are sent to the UI.
class TamperAuth
{
public:
    static constexpr int kChallengeWidth = 192;
    static constexpr int kChallengeHeight = 56;
    static constexpr uint64_t kChallengeTtlMs = 60000ULL;
    static constexpr uint64_t kTicketTtlMs = 180000ULL;
    static constexpr uint64_t kLockoutMs = 30000ULL;
    static constexpr int kMaxFailedAttempts = 5;
    static constexpr uint32_t kPbkdf2Iterations = 120000;

    bool load(const std::wstring &filePath);
    bool hasPin() const;
    TamperAuthStatus status(uint64_t nowMs = 0) const;

    // Issue a new 6-digit random challenge rendered as an anti-OCR RGBA bitmap.
    // outDebugCode is strictly for unit tests; production RPC MUST pass nullptr.
    ChallengePayload requestChallenge(const std::string &action,
            uint64_t nowMs = 0, std::string *outDebugCode = nullptr);

    // Constant-time, single-use verification of challenge code (+ PIN if configured).
    // On success, issues a single-use maintenance ticket bound to expectedAction.
    ChallengeVerifyResult verifyChallenge(const std::string &challengeId,
            const std::string &code,
            const std::string &pin,
            const std::string &expectedAction,
            uint64_t nowMs = 0);

    // Consume a single-use maintenance ticket bound to expectedScope.
    bool consumeTicket(const std::string &ticket,
            const std::string &expectedScope,
            uint64_t nowMs = 0);

    // Verify existing PIN (constant-time PBKDF2-HMAC-SHA256).
    bool verifyPin(const std::string &pin) const;

    // Configure/update Tamper PIN (4..32 UTF-8 chars) or clear it.
    bool setPin(const std::string &newPin, std::string &outError);
    bool clearPin(std::string &outError);

    // Base64 helpers (also used by UI to decode server-rendered RGBA bitmap).
    static std::string base64Encode(const uint8_t *data, size_t len);
    static bool base64Decode(const std::string &b64, std::vector<uint8_t> &out);

    // Returns true ONLY when Windows booted into Safe Mode (SM_CLEANBOOT != 0).
    static bool isWindowsSafeMode();

private:
    struct PendingChallenge {
        std::string id;
        std::string code;
        std::string action;
        uint64_t expiresAtMs = 0;
    };

    struct ActiveTicket {
        std::string token;
        std::string scope;
        uint64_t expiresAtMs = 0;
    };

    static uint64_t defaultNowMs();
    static bool constantTimeEquals(const std::string &a, const std::string &b);
    static bool constantTimeEqualsBytes(const uint8_t *a, const uint8_t *b, size_t len);
    static bool generateRandomBytes(uint8_t *buf, size_t len);
    static std::string bytesToHex(const uint8_t *buf, size_t len);
    static bool hexToBytes(const std::string &hex, std::vector<uint8_t> &out);
    static bool derivePbkdf2Sha256(const std::string &pin,
            const std::vector<uint8_t> &salt, uint32_t iterations,
            std::vector<uint8_t> &outKey32);
    static std::vector<uint8_t> renderChallengeRgba(const std::string &code);

    bool verifyPinLocked(const std::string &pin) const;
    bool saveLocked(std::string *outError = nullptr) const;
    void pruneLocked(uint64_t nowMs);

    mutable std::mutex m_mutex;
    std::wstring m_filePath;
    bool m_pinConfigured = false;
    uint32_t m_iterations = kPbkdf2Iterations;
    std::vector<uint8_t> m_salt;
    std::vector<uint8_t> m_hash;

    int m_failedStreak = 0;
    uint64_t m_lockoutUntilMs = 0;
    std::vector<PendingChallenge> m_challenges;
    std::vector<ActiveTicket> m_tickets;
};

} // namespace zeropup
