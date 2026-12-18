//
// Created by Vishal on 17/12/26.
//

#ifndef RASP_APK_H
#define RASP_APK_H

#include <stdint.h>

namespace rasp {

    bool read_cmdline_package(char out_pkg[128]);
    bool extract_base_apk_cert_sha256(const char* expected_pkg, uint8_t out_sha256[32]);

} // namespace rasp

#endif // RASP_APK_H