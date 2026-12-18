//
// Created by Vishal on 17/12/26.
//

#include "rasp_apk.h"
#include "rasp_crypto.h"
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace rasp {
    namespace {

        int raw_open_ro(const char* path) {
            return static_cast<int>(syscall(__NR_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0));
        }

        bool pread_exact(int fd, void* buf, size_t count, off_t offset) {
            uint8_t* ptr = static_cast<uint8_t*>(buf);
            size_t total = 0;
            while (total < count) {
                ssize_t n = pread(fd, ptr + total, count - total, offset + static_cast<off_t>(total));
                if (n <= 0) return false;
                total += static_cast<size_t>(n);
            }
            return true;
        }

        inline uint16_t read_u16_le(const uint8_t* p) {
            return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
        }

        inline uint32_t read_u32_le(const uint8_t* p) {
            return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
                    (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
        }

        inline uint64_t read_u64_le(const uint8_t* p) {
            return static_cast<uint64_t>(read_u32_le(p)) |
                    (static_cast<uint64_t>(read_u32_le(p + 4)) << 32);
        }

        bool find_base_apk_path(const char* expected_pkg, char out_path[512]) {
            int fd = raw_open_ro("/proc/self/maps");
            if (fd < 0) return false;

            char buf[4096];
            char line[1024];
            size_t line_len = 0;
            bool found = false;
            ssize_t n;

            while (!found && (n = read(fd, buf, sizeof(buf))) > 0) {
                for (ssize_t i = 0; i < n; ++i) {
                    if (buf[i] == '\n') {
                        line[line_len] = '\0';
                        const char* slash = strchr(line, '/');
                        if (slash && strstr(slash, expected_pkg)) {
                            size_t plen = strlen(slash);
                            if (plen > 9 && plen < 512 &&
                                    strcmp(slash + plen - 9, "/base.apk") == 0) {
                                memcpy(out_path, slash, plen + 1);
                                found = true;
                                break;
                            }
                        }
                        line_len = 0;
                    } else if (line_len + 1 < sizeof(line)) {
                        line[line_len++] = buf[i];
                    }
                }
            }
            close(fd);
            return found;
        }

        bool hash_first_cert_from_scheme(const uint8_t* val, size_t len, uint8_t out_sha256[32]) {
            if (len < 12) return false;
            uint32_t signers_len = read_u32_le(val);
            if (4ULL + signers_len > len || signers_len < 8) return false;

            const uint8_t* signer = val + 4;
            uint32_t first_signer_len = read_u32_le(signer);
            if (4ULL + first_signer_len > signers_len || first_signer_len < 4) return false;

            const uint8_t* signed_data = signer + 4;
            uint32_t signed_data_len = read_u32_le(signed_data);
            if (4ULL + signed_data_len > first_signer_len || signed_data_len < 8) return false;

            const uint8_t* sd_body = signed_data + 4;
            uint32_t digests_len = read_u32_le(sd_body);
            if (4ULL + digests_len + 4 > signed_data_len) return false;

            const uint8_t* certs_seq = sd_body + 4 + digests_len;
            uint32_t certs_seq_len = read_u32_le(certs_seq);
            if (4ULL + digests_len + 4ULL + certs_seq_len > signed_data_len || certs_seq_len < 4) return false;

            const uint8_t* first_cert = certs_seq + 4;
            uint32_t cert_len = read_u32_le(first_cert);
            if (4ULL + cert_len > certs_seq_len || cert_len == 0) return false;

            sha256(first_cert + 4, cert_len, out_sha256);
            return true;
        }

    } // namespace

    bool read_cmdline_package(char out_pkg[128]) {
        int fd = raw_open_ro("/proc/self/cmdline");
        if (fd < 0) return false;

        char buf[128] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) return false;

        buf[n] = '\0';
        /* Strip ":process" suffix for multi-process apps */
        char* colon = strchr(buf, ':');
        if (colon) *colon = '\0';

        memcpy(out_pkg, buf, sizeof(buf));
        return out_pkg[0] != '\0';
    }

    bool extract_base_apk_cert_sha256(const char* expected_pkg, uint8_t out_sha256[32]) {
        char apk_path[512];
        if (!find_base_apk_path(expected_pkg, apk_path)) return false;

        int fd = raw_open_ro(apk_path);
        if (fd < 0) return false;

        struct stat st;
        if (fstat(fd, &st) != 0 || st.st_size < 64) {
            close(fd);
            return false;
        }

        const uint64_t file_size = static_cast<uint64_t>(st.st_size);
        const size_t max_eocd = (file_size < 65557ULL) ? static_cast<size_t>(file_size) : 65557u;
        uint8_t* tail = static_cast<uint8_t*>(malloc(max_eocd));
        if (!tail) { close(fd); return false; }

        if (!pread_exact(fd, tail, max_eocd, static_cast<off_t>(file_size - max_eocd))) {
            free(tail);
            close(fd);
            return false;
        }

        int64_t eocd_idx = -1;
        for (int64_t i = static_cast<int64_t>(max_eocd) - 22; i >= 0; --i) {
            if (read_u32_le(&tail[i]) == 0x06054b50u) {
                uint16_t comment_len = read_u16_le(&tail[i + 20]);
                if (static_cast<size_t>(i) + 22u + comment_len == max_eocd) {
                    eocd_idx = i;
                    break;
                }
            }
        }
        if (eocd_idx < 0) { free(tail); close(fd); return false; }

        const uint64_t cd_offset = read_u32_le(&tail[eocd_idx + 16]);
        free(tail);
        if (cd_offset < 32 || cd_offset > file_size) { close(fd); return false; }

        uint8_t footer[24];
        if (!pread_exact(fd, footer, 24, static_cast<off_t>(cd_offset - 24))) {
            close(fd);
            return false;
        }
        if (memcmp(footer + 8, "APK Sig Block 42", 16) != 0) {
            close(fd);
            return false;
        }

        const uint64_t block_size_bottom = read_u64_le(footer);
        if (block_size_bottom < 24 || block_size_bottom + 8 > cd_offset ||
                block_size_bottom + 8 > 16ULL * 1024ULL * 1024ULL) {
            close(fd);
            return false;
        }

        const size_t total_block = static_cast<size_t>(block_size_bottom + 8);
        uint8_t* block = static_cast<uint8_t*>(malloc(total_block));
        if (!block) { close(fd); return false; }

        if (!pread_exact(fd, block, total_block, static_cast<off_t>(cd_offset - total_block))) {
            free(block);
            close(fd);
            return false;
        }
        close(fd);

        bool ok = false;
        if (read_u64_le(block) == block_size_bottom) {
            uint8_t v2_hash[32], v3_hash[32];
            bool has_v2 = false, has_v3 = false;
            size_t offset = 8;
            const size_t pairs_end = total_block - 24;

            while (offset + 12 <= pairs_end) {
                uint64_t pair_len = read_u64_le(&block[offset]);
                if (pair_len < 4 || offset + 8 + pair_len > pairs_end) break;

                uint32_t id = read_u32_le(&block[offset + 8]);
                const uint8_t* val = &block[offset + 12];
                size_t val_len = static_cast<size_t>(pair_len - 4);

                if (id == 0xf05368c0u) {        /* APK Signature Scheme v3 */
                    has_v3 = hash_first_cert_from_scheme(val, val_len, v3_hash);
                } else if (id == 0x7109871au) { /* APK Signature Scheme v2 */
                    has_v2 = hash_first_cert_from_scheme(val, val_len, v2_hash);
                }
                offset += 8 + static_cast<size_t>(pair_len);
            }

            if (has_v3) {
                memcpy(out_sha256, v3_hash, 32);
                ok = true;
            } else if (has_v2) {
                memcpy(out_sha256, v2_hash, 32);
                ok = true;
            }
        }

        free(block);
        return ok;
    }

} // namespace rasp