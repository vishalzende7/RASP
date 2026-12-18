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

    void JNICALL jni_load_config(JNIEnv *env, jclass thizz, jobject j_context, jstring jEnv) {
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
    if (g_integrity_state == EXPECTED_CLEAN_MASK && !g_threat_detected) {
        return 1;
    }
    if (g_trigger_armed && g_threat_action == RASP_ACTION_EXIT) {
        rasp::raw_exit_process(1);
    }
    return 0;
}
}