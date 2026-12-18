//
// Created by Vishal on 18/12/26.
//

#ifndef ROOTDETECTION_UTILS_H
#define ROOTDETECTION_UTILS_H

#include <android/log.h>
#include <stdarg.h>

namespace rasp {
    constexpr const char *TAG = "RASP";

    inline void v(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

    inline void d(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

    inline void i(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

    inline void e(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

    inline void v(const char *fmt, ...) {
        va_list args;
        va_start(args, fmt);
        __android_log_vprint(ANDROID_LOG_VERBOSE, TAG, fmt, args);
    }

    inline void d(const char *fmt, ...) {
        va_list args;
        va_start(args, fmt);
        __android_log_vprint(ANDROID_LOG_DEBUG, TAG, fmt, args);
    }

    inline void i(const char *fmt, ...) {
        va_list args;
        va_start(args, fmt);
        __android_log_vprint(ANDROID_LOG_INFO, TAG, fmt, args);
    }

    inline void e(const char *fmt, ...) {
        va_list args;
        va_start(args, fmt);
        __android_log_vprint(ANDROID_LOG_ERROR, TAG, fmt, args);
    }
}

#endif //ROOTDETECTION_UTILS_H
