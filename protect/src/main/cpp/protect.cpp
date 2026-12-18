#include <jni.h>
#include <string>
#include <sys/syscall.h>
#include "app_verify.h"


std::string key = "MYSOME_KEY_!@#!@#";

extern "C" JNIEXPORT jstring JNICALL
Java_com_vishal_protect_AppProtect_verifySysLoad(
        JNIEnv* env,
        jobject /* this */) {

    return env->NewStringUTF(key.c_str());
}