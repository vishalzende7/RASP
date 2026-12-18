//
// Created by Vishal on 17/12/26.
//

#ifndef RASP_VAULT_H
#define RASP_VAULT_H

#include <jni.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    RASP_ACTION_IGNORE = 0,  /* Hard-stop bypass for problematic devices */
    RASP_ACTION_EXIT   = 1   /* Immediate inline-syscall process termination */
} RaspThreatAction;

/**
 * Call once from libappcore.so's JNI_OnLoad.
 * Registers AppProtector's native methods directly onto libappcore.so
 * so no separate libraspvault.so exists.
 */
int rasp_vault_bind_jni(JNIEnv* env);

/**
 * Call from libappcore.so's JNI_OnLoad to set threat enforcement policy.
 * Default is RASP_ACTION_EXIT.
 */
void rasp_vault_configure(RaspThreatAction action);

/**
 * Scattered integrity check called throughout libappcore.so functions.
 * Returns 1 if config loaded, app identity verified, and runtime probes clean;
 * returns 0 otherwise (and triggers exit if RASP_ACTION_EXIT + trigger armed).
 */
int rasp_vault_verify(void);

/**
 * Optional inline guard for scattering across target functions without
 * relying on a single central call site.
 */
static inline int rasp_vault_guard_inline(void) {
    return rasp_vault_verify();
}

#ifdef __cplusplus
}
#endif

#endif // RASP_VAULT_H
