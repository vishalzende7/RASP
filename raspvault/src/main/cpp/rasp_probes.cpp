//
// Created by Vishal on 17/12/26.
//

#include "rasp_probes.h"
#include "utils.h"
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <errno.h>
#include <sys/system_properties.h>

namespace rasp {
    namespace {

        int raw_open_ro(const char* path) {
            return static_cast<int>(syscall(__NR_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0));
        }

        bool raw_exists(const char* path) {
            return syscall(__NR_faccessat, AT_FDCWD, path, F_OK, 0) == 0;
        }

    } // namespace

    bool probe_root_clean() {
        static const char* const su_paths[] = {
                "/system/bin/su",
                "/system/xbin/su",
                "/sbin/su",
                "/vendor/bin/su",
                "/vendor/xbin/su",
                "/system/sd/xbin/su",
                "/system/bin/failsafe/su",
                "/data/local/su",
                "/data/local/bin/su",
                "/data/local/xbin/su"
        };
        for (size_t i = 0; i < sizeof(su_paths) / sizeof(su_paths[0]); ++i) {
            if (raw_exists(su_paths[i])) return false;
        }
        return true;
    }

    bool probe_mounts_clean() {
        int fd = raw_open_ro("/proc/self/mounts");
        if (fd < 0) return true;

        char buf[4096];
        ssize_t n;
        bool clean = true;
        while ((n = read(fd, buf, sizeof(buf) - 1)) > 0) {
            buf[n] = '\0';
            if (strstr(buf, "magisk") || strstr(buf, "core/mirror") ||
                strstr(buf, "core/img") || strstr(buf, "ksu") ||
                strstr(buf, "kernelsu") || strstr(buf, "apatch")) {
                clean = false;
                break;
            }
        }
        close(fd);
        return clean;
    }

    bool probe_tracer_clean() {
        int fd = raw_open_ro("/proc/self/status");
        if (fd < 0) return true;

        char buf[2048] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) return true;

        const char* tp = strstr(buf, "TracerPid:");
        return !(tp && atoi(tp + 10) != 0);
    }

    bool probe_maps_clean() {
        int fd = raw_open_ro("/proc/self/maps");
        if (fd < 0) return true;

        char buf[4096];
        ssize_t n;
        bool clean = true;
        while ((n = read(fd, buf, sizeof(buf) - 1)) > 0) {
            buf[n] = '\0';
            if (strstr(buf, "frida") || strstr(buf, "gum-js-loop") ||
                    strstr(buf, "xposed") || strstr(buf, "substrate")) {
                clean = false;
                break;
            }
        }
        close(fd);
        return clean;
    }

    bool probe_all_runtime_clean() {
        return probe_root_clean() && probe_mounts_clean() && probe_tracer_clean() && probe_maps_clean();
    }

} // namespace rasp