//
// Created by Vishal on 17/12/26.
//
#include "rasp_source.h"
#include "utils.h"
#include <string.h>

namespace rasp {
    jint resolve_raw_res_id(JNIEnv *env, jobject context, jobject resources, const char *file_name) {
        i("resolve_raw_res_id %s", file_name);
        jclass ctx_cls = env->GetObjectClass(context);
        jmethodID mid_pkg = env->GetMethodID(ctx_cls, "getPackageName", "()Ljava/lang/String;");
        jstring j_pkg = static_cast<jstring>(env->CallObjectMethod(context, mid_pkg));
        env->DeleteLocalRef(ctx_cls);
        if (env->ExceptionCheck() || !j_pkg) {
            env->ExceptionClear();
            return 0;
        }

        jclass res_cls = env->GetObjectClass(resources);
        jmethodID mid_get_id = env->GetMethodID(
                res_cls, "getIdentifier", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)I");

        jstring j_name = env->NewStringUTF(file_name);
        jstring j_type = env->NewStringUTF("raw");
        jint id = env->CallIntMethod(resources, mid_get_id, j_name, j_type, j_pkg);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            id = 0;
        }

        env->DeleteLocalRef(j_name);
        env->DeleteLocalRef(j_type);
        env->DeleteLocalRef(j_pkg);
        env->DeleteLocalRef(res_cls);
        return id;
    }

    ssize_t load_config_bytes(JNIEnv *env,
            jobject context,
            const char* targetEnv,
            uint8_t *out_buf,
            size_t max_len) {
        if (!env || !context || !out_buf || max_len == 0 || !targetEnv) return -1;
        i("getting file for %s", targetEnv);
        jclass ctx_cls = env->GetObjectClass(context);
        jmethodID mid_get_res = env->GetMethodID(
                ctx_cls, "getResources", "()Landroid/content/res/Resources;");
        jobject resources = env->CallObjectMethod(context, mid_get_res);
        env->DeleteLocalRef(ctx_cls);
        if (env->ExceptionCheck() || !resources) {
            e("error occured");
            env->ExceptionClear();
            return -1;
        }

        auto file_name = (strcmp(targetEnv, "prod") == 0) ? "rasp_prod" : "rasp_dev";
        i("getting file %s", file_name);
        jint res_id = resolve_raw_res_id(env, context, resources, file_name);
        if (res_id == 0) {
            i("no id found");
            env->DeleteLocalRef(resources);
            return -1;
        }
        i("File ID %d", res_id);
        jclass res_cls = env->GetObjectClass(resources);
        jmethodID mid_open = env->GetMethodID(
                res_cls, "openRawResource", "(I)Ljava/io/InputStream;");
        jobject input_stream = env->CallObjectMethod(resources, mid_open, res_id);
        env->DeleteLocalRef(res_cls);
        env->DeleteLocalRef(resources);
        if (env->ExceptionCheck() || !input_stream) {
            i("read exception");
            env->ExceptionClear();
            return -1;
        }
        i("File read");
        jclass is_cls = env->GetObjectClass(input_stream);
        jmethodID mid_read = env->GetMethodID(is_cls, "read", "([BII)I");
        jmethodID mid_close = env->GetMethodID(is_cls, "close", "()V");

        constexpr jint CHUNK = 512;
        jbyteArray j_chunk = env->NewByteArray(CHUNK);
        size_t total = 0;
        bool ok = (j_chunk != nullptr);

        while (ok) {
            jint n = env->CallIntMethod(input_stream, mid_read, j_chunk, 0, CHUNK);
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                ok = false;
                break;
            }
            if (n < 0) break; // EOF
            if (total + static_cast<size_t>(n) > max_len) {
                ok = false;
                break;
            }
            env->GetByteArrayRegion(j_chunk, 0, n, reinterpret_cast<jbyte *>(out_buf + total));
            total += static_cast<size_t>(n);
        }

        env->CallVoidMethod(input_stream, mid_close);
        if (env->ExceptionCheck()) env->ExceptionClear();

        if (j_chunk) env->DeleteLocalRef(j_chunk);
        env->DeleteLocalRef(is_cls);
        env->DeleteLocalRef(input_stream);

        return ok ? static_cast<ssize_t>(total) : -1;
    }
}