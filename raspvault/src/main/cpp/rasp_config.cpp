//
// Created by Vishal on 17/12/26.
//

#include "rasp_config.h"
#include "rasp_crypto.h"
#include <string.h>

namespace rasp {
    namespace {

/* Vendor key XOR 0x5A (matches DEFAULT_VENDOR_KEY in tools/gen_rasp_file.py) */
        constexpr uint8_t VENDOR_KEY_MASKED[32] = {
                0xC5, 0x16, 0x71, 0xD4, 0x2B, 0xF9, 0x5F, 0x8C,
                0xB2, 0x18, 0x9B, 0xC0, 0x61, 0x25, 0x0A, 0x77,
                0x36, 0x42, 0xF3, 0xBE, 0x89, 0x51, 0x28, 0x0B,
                0xAC, 0xFA, 0xD6, 0x14, 0x73, 0x8B, 0xED, 0x6F
        };

    } // namespace

    /**
     * Helper to manually populate a RaspConfig struct.
     */
    void fill_rasp_config(RaspConfig& out_cfg,
                          uint8_t env,
                          const char* package_name,
                          const char* app_name,
                          const uint8_t* cert_sha256) {
        memset(&out_cfg, 0, sizeof(out_cfg));
        out_cfg.env = env;

        if (package_name) {
            strncpy(out_cfg.package_name, package_name, sizeof(out_cfg.package_name) - 1);
            out_cfg.package_name[sizeof(out_cfg.package_name) - 1] = '\0';
        }

        if (app_name) {
            strncpy(out_cfg.app_name, app_name, sizeof(out_cfg.app_name) - 1);
            out_cfg.app_name[sizeof(out_cfg.app_name) - 1] = '\0';
        }

        if (cert_sha256) {
            memcpy(out_cfg.cert_sha256, cert_sha256, sizeof(out_cfg.cert_sha256));
        }

        out_cfg.loaded = 1;
    }

    bool decrypt_and_parse_config(const uint8_t* raw, size_t raw_len, RaspConfig& out_cfg) {
        if (!raw || raw_len != RASP_FILE_SIZE) return false;
        if (memcmp(raw, "RSPF", 4) != 0) return false;

        uint8_t vkey[32], enc_key[32], mac_key[32], expected_tag[32];
        for (size_t i = 0; i < 32; ++i) vkey[i] = VENDOR_KEY_MASKED[i] ^ 0x5Au;

        hmac_sha256(vkey, 32, reinterpret_cast<const uint8_t*>("rasp-enc-v1"), 11, enc_key);
        hmac_sha256(vkey, 32, reinterpret_cast<const uint8_t*>("rasp-mac-v1"), 11, mac_key);

        bool ok = false;
        const size_t authed_len = 4 + 16 + RASP_PAYLOAD_SIZE;
        hmac_sha256(mac_key, 32, raw, authed_len, expected_tag);

        if (ct_memcmp(expected_tag, raw + authed_len, 32) == 0) {
            uint8_t plain[RASP_PAYLOAD_SIZE];
            hmac_ctr_xor(enc_key, raw + 4, raw + 20, plain, RASP_PAYLOAD_SIZE);

            if (memcmp(plain, "RSP2", 4) == 0 && plain[4] == 1) {
                memset(&out_cfg, 0, sizeof(out_cfg));
                out_cfg.env = plain[5];
                memcpy(out_cfg.package_name, plain + 8, 127);
                memcpy(out_cfg.app_name,     plain + 136, 63);
                memcpy(out_cfg.cert_sha256,  plain + 200, 32);
                out_cfg.loaded = 1;
                ok = true;
            }
            secure_zero(plain, sizeof(plain));
        }

        secure_zero(vkey, sizeof(vkey));
        secure_zero(enc_key, sizeof(enc_key));
        secure_zero(mac_key, sizeof(mac_key));
        return ok;
    }

} // namespace rasp