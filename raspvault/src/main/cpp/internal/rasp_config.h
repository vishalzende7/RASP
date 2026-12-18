//
// Created by Vishal on 17/12/26.
//

#ifndef RASP_CONFIG_H
#define RASP_CONFIG_H

#include <stddef.h>
#include <stdint.h>

namespace rasp {

    constexpr size_t RASP_FILE_SIZE    = 284;
    constexpr size_t RASP_PAYLOAD_SIZE = 232;

    struct RaspConfig {
        uint8_t loaded;
        uint8_t env;               /* 1 = prod, 0 = noprod */
        char    package_name[128];
        char    app_name[64];
        uint8_t cert_sha256[32];
    };

    void fill_rasp_config(RaspConfig& out_cfg,
            uint8_t env,
            const char* package_name,
            const char* app_name,
            const uint8_t* cert_sha256);

    bool decrypt_and_parse_config(const uint8_t* raw, size_t raw_len, RaspConfig& out_cfg);

} // namespace rasp

#endif // RASP_CONFIG_H