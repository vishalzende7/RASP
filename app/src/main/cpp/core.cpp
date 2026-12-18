//
// Created by Vishal on 17/12/26.
//
#include "jni.h"
#include <stdint.h>
#include <stddef.h>
#include "rasp_vault.h"
#include "unistd.h"
#include <sys/syscall.h>
#include <android/log.h>

extern "C" JNIEXPORT jint JNICALL Java_com_vishal_rootdetection_AppClass_getKey(
        JNIEnv *env,
        jobject /* this */) {
    __android_log_print(ANDROID_LOG_INFO, "CoreLib", "Get Key Called");
    rasp_vault_verify();

    return 0;
};

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {

    JNIEnv *env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR; // Fails library load with UnsatisfiedLinkError
    }
    rasp_vault_bind_jni(env);
    rasp_vault_configure(RASP_ACTION_EXIT);
    return JNI_VERSION_1_6;
}