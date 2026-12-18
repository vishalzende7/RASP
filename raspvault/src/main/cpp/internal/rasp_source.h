//
// Created by Vishal on 17/12/26.
//

#ifndef RASP_SOURCE_H
#define RASP_SOURCE_H

#include <jni.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <string.h>

namespace rasp {

/**
 * Loads raw encrypted config bytes by file name into `out_buf`.
 * Returns exact byte count read on success, or -1 on error.
 */
    ssize_t load_config_bytes(JNIEnv* env,
            jobject context,
            const char* res_id,
            uint8_t* out_buf,
            size_t max_len);

} // namespace rasp

#endif // RASP_SOURCE_H
