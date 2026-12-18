//
// Created by Vishal on 18/12/26.
//

#include "rasp_config.h"
#include "rasp_vault.h"
#include "rasp_kill.h"
#include "utils.h"
#include "rasp_probes.h"
#include "rasp_source.h"
#include "rasp_crypto.h"
#include "rasp_apk.h"
#include <unistd.h>
#include <pthread.h>
#include <jni.h>
#include <string.h>
#include <string>

namespace {
    constexpr uint32_t SEED_STATE = 0xA5C3917Du;
    constexpr uint32_t MAGIC_CFG_OK = 0x614D7E29u;
    constexpr uint32_t MAGIC_ID_OK = 0x2B95C310u;
    constexpr uint32_t MAGIC_ENV_CLEAN = 0x5072A4E8u;
    constexpr uint32_t EXPECTED_CLEAN_MASK = 0xBF6988ACu;

    rasp::RaspConfig g_config = {};
    volatile uint32_t g_integrity_state = SEED_STATE;
    volatile int g_id_verified = 0;
    volatile int g_trigger_armed = 1; // 0 = false, 1 = true
    volatile int g_threat_detected = 0; //currently logic is invalid, todo
    volatile int g_threat_action = RASP_ACTION_EXIT;
    bool fill_manual = true;

    pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_once_t g_monitor_once = PTHREAD_ONCE_INIT;

    void enforce_threat(bool require_trigger_armed) {
        g_threat_detected = 1;
        g_integrity_state &= ~MAGIC_ENV_CLEAN;
        if (g_threat_action == RASP_ACTION_EXIT) {
            if (!require_trigger_armed || g_trigger_armed) {
                rasp::raw_exit_process(1);
            }
        }
        rasp::i("Threat detected, but not exiting app");
    }

    void *monitor_thread_fn(void * /*arg*/) {
        for (;;) {
            if (!rasp::probe_all_runtime_clean()) {
                enforce_threat(true /* obey setTriggerCheck */);
            }
            sleep(25);
        }
        return nullptr;
    }

    void start_monitor_once() {
        pthread_t tid;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_create(&tid, &attr, monitor_thread_fn, nullptr);
        pthread_attr_destroy(&attr);
    }

    std::string get_build_type(JNIEnv *env, jobject context) {
        if (!env || !context) return "";

        std::string build_type;

        jclass ctx_cls = env->GetObjectClass(context);
        if (ctx_cls) {
            jmethodID mid_get_pkg = env->GetMethodID(ctx_cls, "getPackageName", "()Ljava/lang/String;");
            if (mid_get_pkg) {
                jstring j_pkg_name = static_cast<jstring>(env->CallObjectMethod(context, mid_get_pkg));
                if (j_pkg_name && !env->ExceptionCheck()) {
                    const char *pkg_chars = env->GetStringUTFChars(j_pkg_name, nullptr);
                    if (pkg_chars) {
                        std::string build_config_class_name = pkg_chars;
                        env->ReleaseStringUTFChars(j_pkg_name, pkg_chars);

                        for (char &c : build_config_class_name) {
                            if (c == '.') c = '/';
                        }
                        build_config_class_name += "/BuildConfig";

                        jclass bc_cls = env->FindClass(build_config_class_name.c_str());
                        if (env->ExceptionCheck()) {
                            env->ExceptionClear();
                            bc_cls = nullptr;
                        }

                        if (bc_cls) {
                            jfieldID field_id = env->GetStaticFieldID(bc_cls, "BUILD_TYPE", "Ljava/lang/String;");
                            if (env->ExceptionCheck() || !field_id) {
                                env->ExceptionClear();
                                field_id = env->GetStaticFieldID(bc_cls, "env", "Ljava/lang/String;");
                                if (env->ExceptionCheck()) {
                                    env->ExceptionClear();
                                    field_id = nullptr;
                                }
                            }

                            if (field_id) {
                                jstring j_build_type = static_cast<jstring>(env->GetStaticObjectField(bc_cls, field_id));
                                if (j_build_type && !env->ExceptionCheck()) {
                                    const char *bt_chars = env->GetStringUTFChars(j_build_type, nullptr);
                                    if (bt_chars) {
                                        build_type = bt_chars;
                                        env->ReleaseStringUTFChars(j_build_type, bt_chars);
                                    }
                                    env->DeleteLocalRef(j_build_type);
                                } else if (env->ExceptionCheck()) {
                                    env->ExceptionClear();
                                }
                            }
                            env->DeleteLocalRef(bc_cls);
                        }
                    }
                    env->DeleteLocalRef(j_pkg_name);
                } else if (env->ExceptionCheck()) {
                    env->ExceptionClear();
                }
            } else if (env->ExceptionCheck()) {
                env->ExceptionClear();
            }
            env->DeleteLocalRef(ctx_cls);
        } else if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }

        // Fallback to android.os.Build.TYPE
        if (build_type.empty()) {
            jclass build_cls = env->FindClass("android/os/Build");
            if (build_cls && !env->ExceptionCheck()) {
                jfieldID type_field = env->GetStaticFieldID(build_cls, "TYPE", "Ljava/lang/String;");
                if (type_field && !env->ExceptionCheck()) {
                    jstring j_type = static_cast<jstring>(env->GetStaticObjectField(build_cls, type_field));
                    if (j_type && !env->ExceptionCheck()) {
                        const char *type_chars = env->GetStringUTFChars(j_type, nullptr);
                        if (type_chars) {
                            build_type = type_chars;
                            env->ReleaseStringUTFChars(j_type, type_chars);
                        }
                        env->DeleteLocalRef(j_type);
                    } else if (env->ExceptionCheck()) {
                        env->ExceptionClear();
                    }
                } else if (env->ExceptionCheck()) {
                    env->ExceptionClear();
                }
                env->DeleteLocalRef(build_cls);
            } else if (env->ExceptionCheck()) {
                env->ExceptionClear();
            }
        }

        return build_type;
    }

    void JNICALL jni_load_config(JNIEnv *env, jclass thizz, jobject j_context, jstring jEnv) {
        if (fill_manual) {
            rasp::RaspConfig manual_cfg = {};
            const char* package_name = "com.vishal.rootdetection";
            const char* app_name = "root detection";
            auto bType = get_build_type(env, j_context);
            rasp::i("Build Type %s",bType.c_str());
            uint8_t certProd[32] = {
                    0xBF, 0x23, 0x3F, 0x0F, 0x83, 0x60, 0x97, 0x96,
                    0xED, 0xBB, 0x28, 0x8F, 0x58, 0xCF, 0x85, 0x13,
                    0xAC, 0x1D, 0x41, 0xB1, 0x4F, 0x80, 0x29, 0xCD,
                    0xCB, 0xD5, 0xCF, 0x6C, 0xBD, 0x54, 0x4F, 0x67
            };
            uint8_t certDebug[32] = {
                    0x68, 0x66, 0xc9, 0x4a, 0x25, 0x1c, 0xa5, 0xcb,
                    0xa9, 0xb3, 0x4a, 0x95, 0xe6, 0x6f, 0xcd, 0xc3,
                    0x04, 0xa5, 0x7d, 0x8c, 0x59, 0x19, 0x7b, 0x31,
                    0x54, 0x2f, 0xfd, 0x18, 0x89, 0xc3, 0x97, 0xb2
            };
            if(bType == "debug") {
                rasp::fill_rasp_config(manual_cfg, 0, package_name, app_name, certDebug);
            } else {
                rasp::fill_rasp_config(manual_cfg, 0, package_name, app_name, certProd);
            }

            pthread_mutex_lock(&g_lock);
            g_config = manual_cfg;
            g_integrity_state = SEED_STATE ^ MAGIC_CFG_OK;
            pthread_mutex_unlock(&g_lock);
            return;
        }

        if (!j_context || !jEnv) return;
        auto env_name = env->GetStringUTFChars(jEnv, nullptr);
        uint8_t raw[rasp::RASP_FILE_SIZE];
        ssize_t n = rasp::load_config_bytes(env, j_context, env_name, raw, sizeof(raw));
        if (n == static_cast<ssize_t>(rasp::RASP_FILE_SIZE)) {
            rasp::RaspConfig parsed = {};
            if (rasp::decrypt_and_parse_config(raw, static_cast<size_t>(n), parsed)) {
                pthread_mutex_lock(&g_lock);
                g_config = parsed;
                g_integrity_state = SEED_STATE ^ MAGIC_CFG_OK;
                pthread_mutex_unlock(&g_lock);
            }
        }
        rasp::secure_zero(raw, sizeof(raw));
        if (env_name) env->ReleaseStringUTFChars(jEnv, env_name);
    }

    void JNICALL jni_init_verify(JNIEnv *env, jclass, jstring j_app_name, jstring j_pkg_name) {
        if (!g_config.loaded || !j_app_name || !j_pkg_name) {
            enforce_threat(true);
            return;
        }
        const char* app_c = env->GetStringUTFChars(j_app_name, nullptr);
        const char* pkg_c = env->GetStringUTFChars(j_pkg_name, nullptr);
        bool ok = false;
        if (app_c && pkg_c){
            bool java_match = (strcmp(app_c, g_config.app_name) == 0) &&
                    (strcmp(pkg_c, g_config.package_name) == 0);

            //Hard Check through base apk, this will slow the app.
            char real_pkg[128] = {0};
            bool cmdline_ok = rasp::read_cmdline_package(real_pkg) &&
                    (strcmp(real_pkg, g_config.package_name) == 0);


            //Signing certificate check
            uint8_t real_cert[32] = {0};
            bool cert_ok = rasp::extract_base_apk_cert_sha256(g_config.package_name, real_cert) &&
                    (rasp::ct_memcmp(real_cert, g_config.cert_sha256, 32) == 0);

            ok = java_match && cmdline_ok && cert_ok;

            if (app_c) env->ReleaseStringUTFChars(j_app_name, app_c);
            if (pkg_c) env->ReleaseStringUTFChars(j_pkg_name, pkg_c);
        }

        if (!ok) {
            g_id_verified = 0;
            enforce_threat(true);
            return;
        }

        g_id_verified = 1;
        g_integrity_state ^= MAGIC_ID_OK;

        if (rasp::probe_all_runtime_clean()) {
            g_integrity_state ^= MAGIC_ENV_CLEAN;
        } else {
            enforce_threat(true);
        }
        pthread_once(&g_monitor_once, start_monitor_once);
    }

    void JNICALL jni_iSet_trigger_check(JNIEnv *env, jclass, jboolean enable) {
        g_trigger_armed = (enable == JNI_TRUE) ? 1 : 0;
        if (g_trigger_armed && g_threat_detected) {
            enforce_threat(true);
        }

    }
} //namespace end

extern "C" {
__attribute__((visibility("default")))
int rasp_vault_bind_jni(JNIEnv *env) {
    if (!env) return -1;
    jclass cls = env->FindClass("com/vishal/raspvault/AppProtect");
    if (!cls) {
        env->ExceptionClear();
        return -1;
    }

    static const JNINativeMethod methods[] = {
            {"loadConfig", "(Landroid/content/Context;Ljava/lang/String;)V", reinterpret_cast<void *>(jni_load_config)},
            {"initVerify", "(Ljava/lang/String;Ljava/lang/String;)V", reinterpret_cast<void *>(jni_init_verify)},
            {"iSetTriggerCheck", "(Z)V", reinterpret_cast<void *>(jni_iSet_trigger_check)}
    };

    int rc = env->RegisterNatives(cls, methods, 3);
    env->DeleteLocalRef(cls);
    return (rc == JNI_OK) ? 0 : -1;
}

__attribute__((visibility("default")))
void rasp_vault_configure(RaspThreatAction action) {
    g_threat_action = (action == RASP_ACTION_IGNORE) ? RASP_ACTION_IGNORE : RASP_ACTION_EXIT;
}
__attribute__((visibility("default")))
int rasp_vault_verify(void) {
    rasp::i("Verifying App %d", g_integrity_state);
    if (g_integrity_state == EXPECTED_CLEAN_MASK && !g_threat_detected) {
        return 1;
    }
    if (g_trigger_armed && g_threat_action == RASP_ACTION_EXIT) {
        rasp::raw_exit_process(1);
    }
    return 0;
}
}