# RaspVault (`:raspvault`) Integration & Usage Guide

`raspvault` is a light-weight, native Runtime Application Self-Protection (RASP) security library for Android applications. It provides runtime threat detection (root checks, tracer/debugger detection, hooked memory maps, signature verification, package integrity checks) and native enforcement.

This document provides step-by-step instructions on:
1. Configuring package details and certificate keys in `:raspvault`.
2. Building and compiling `:raspvault` as an `.aar` package.
3. Adding the `.aar` file into a target Android project.
4. Initializing and using `:raspvault` from **Java / Kotlin** code.
5. Initializing and using `:raspvault` from **C / C++** native code via Prefab.

---

## 1. Configuring Package & Certificate Keys Before Compilation

Before compiling the library into an `.aar`, you must configure the target application's metadata (Package Name, App Name, and SHA-256 Signing Certificate hashes) within the native source.

### File to Modify
Edit `raspvault/src/main/cpp/raspvault.cpp` in the `:raspvault` module.

### Step 1: Set App Name & Package Name
Inside `jni_load_config(...)`:

```cpp
const char* package_name = "com.yourdomain.yourapp"; // Target App Package Name
const char* app_name     = "Your Application Name";  // Target App Name
```

### Step 2: Configure SHA-256 Certificate Hashes
Generate the SHA-256 fingerprint of your release and debug keystores:

```bash
keytool -list -v -keystore your_release_key.jks -alias your_alias
```

Convert the 32-byte hex fingerprint into byte arrays for Debug (`certDebug`) and Release (`certProd`) in `raspvault.cpp`:

```cpp
uint8_t certProd[32] = {
    0xBF, 0x23, 0x3F, 0x0F, 0x83, 0x60, 0x97, 0x96,
    0xED, 0xBB, 0x28, 0x8F, 0x58, 0xCF, 0x85, 0x13,
    0xAC, 0x1D, 0x41, 0xB1, 0x4F, 0x80, 0x29, 0xCD,
    0xCB, 0xD5, 0xCF, 0x6C, 0xBD, 0x54, 0x4F, 0x67
};

uint8_t certDebug[32] = {
    0x68, 0x66, 0xC9, 0x4A, 0x25, 0x1C, 0xA5, 0xCB,
    0xA9, 0xB3, 0x4A, 0x95, 0xE6, 0x6F, 0xCD, 0xC3,
    0x04, 0xA5, 0x7D, 0x8C, 0x59, 0x19, 0x7B, 0x31,
    0x54, 0x2F, 0xFD, 0x18, 0x89, 0xC3, 0x97, 0xB2
};
```

---

## 2. Compiling `:raspvault` into `.aar` Files

You can compile `:raspvault` using either a single unified AAR (with runtime build-type detection) or separate AAR files for Debug and Release build variants.

---

### Approach A: Separate Build Variant AARs (`assembleDebug` and `assembleRelease`)

If you prefer building separate AARs dedicated to Debug and Release variants of your target application:

1. **Build Debug AAR:**
   Ensure `certDebug` key is set in `raspvault.cpp`, then run:
   ```bash
   ./gradlew :raspvault:assembleDebug
   ```
   **Output:** `raspvault/build/outputs/aar/raspvault-debug.aar`

2. **Build Release AAR:**
   Ensure `certProd` key is set in `raspvault.cpp`, then run:
   ```bash
   ./gradlew :raspvault:assembleRelease
   ```
   **Output:** `raspvault/build/outputs/aar/raspvault-release.aar`

---

### Approach B: Single Unified AAR (Unified Build)

Run the Gradle release assembly task:
```bash
./gradlew :raspvault:assembleRelease
```
**Output:** `raspvault/build/outputs/aar/raspvault-release.aar`

*(Alternatively, to publish to local Maven repository for local testing, run `./gradlew :raspvault:publishReleasePublicationToMavenLocal`)*.

---

## 3. Adding `.aar` Files into the Target Android Project

### Step 1: Copy the AAR Files
Copy the generated `.aar` file(s) into the `app/libs/` directory of your target Android application project.

### Step 2: Configure Target `app/build.gradle`
In your target project's `app/build.gradle` (or `build.gradle.kts`), enable **Prefab**, configure the **C++ static STL**, and add the appropriate `.aar` dependency:

```groovy
android {
    ...
    defaultConfig {
        ...
        ndk {
            abiFilters 'arm64-v8a', 'armeabi-v7a', 'x86_64'
        }
        externalNativeBuild {
            cmake {
                arguments "-DANDROID_STL=c++_static"
            }
        }
    }

    buildFeatures {
        prefab true
        buildConfig true
    }
}

dependencies {
    // Option A: If using separate debug and release AARs
    debugImplementation files('libs/raspvault-debug.aar')
    releaseImplementation files('libs/raspvault-release.aar')

    // Option B: If using a single unified AAR
    // implementation files('libs/raspvault-release.aar')
}
`````

---

## 4. Initializing from Java / Kotlin Code

In your application entry point (e.g., custom `Application` class), initialize `AppProtect`.

### Kotlin Implementation Example

```kotlin
package com.yourdomain.yourapp

import android.app.Application
import com.vishal.raspvault.AppProtect

class MyAppClass : Application() {
    init {
        // Load target app's native library which links raspvault
        System.loadLibrary("core")
    }

    override fun onCreate() {
        super.onCreate()

        // Optional: Disable active exit trigger during debugging/development
        // AppProtect.setTriggerCheck(false)

        // Initialize AppProtect with context, app name, and package name
        val protect = AppProtect(this)
        protect.init(
            "Your Application Name",
            packageName
        )
    }
}
```

### Java Implementation Example

```java
package com.yourdomain.yourapp;

import android.app.Application;
import com.vishal.raspvault.AppProtect;

public class MyAppClass extends Application {
    static {
        System.loadLibrary("core");
    }

    @Override
    public void onCreate() {
        super.onCreate();

        // Optional: AppProtect.setTriggerCheck(false);

        AppProtect protect = new AppProtect(this);
        protect.init("Your Application Name", getPackageName());
    }
}
```

### Key Java/Kotlin APIs
* `AppProtect(Context context)`: Loads the configuration.
* `protect.init(String appName, String packageName)`: Performs app identity verification (Package name, App name, CMDLINE process name, SHA-256 certificate validation) and starts the background threat monitoring thread.
* `AppProtect.setTriggerCheck(boolean enable)`: Dynamically arms (`true`) or disarms (`false`) active threat enforcement exit actions.

---

## 5. Initializing & Using from Native C / C++ Code

Because `raspvault` publishes native headers via Android **Prefab**, you can link directly to `raspvault::raspvault` from your project's CMake script.

### Step 1: Update Target `CMakeLists.txt`
In your target project's `src/main/cpp/CMakeLists.txt`:

```cmake
cmake_minimum_required(VERSION 3.22.1)
project("core")

# Find raspvault Prefab package
find_package(raspvault REQUIRED CONFIG)

add_library(${CMAKE_PROJECT_NAME} SHARED
        core.cpp
)

target_link_libraries(${CMAKE_PROJECT_NAME} PRIVATE
        raspvault::raspvault
        log
)
```

### Step 2: Bind JNI & Configure Enforcement in `JNI_OnLoad`
In your native C++ file (e.g., `core.cpp`):

```cpp
#include <jni.h>
#include <android/log.h>
#include "rasp_vault.h"

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }

    // 1. Register AppProtect JNI native methods directly onto your library
    rasp_vault_bind_jni(env);

    // 2. Configure threat action (RASP_ACTION_EXIT or RASP_ACTION_IGNORE)
    rasp_vault_configure(RASP_ACTION_EXIT);

    return JNI_VERSION_1_6;
}
```

### Step 3: Perform Scattered Verification Checks
Scatter `rasp_vault_verify()` inside critical functions throughout your native code:

```cpp
#include <jni.h>
#include "rasp_vault.h"

extern "C" JNIEXPORT jint JNICALL Java_com_yourdomain_yourapp_MyAppClass_getKey(
        JNIEnv *env,
        jobject /* thiz */) {

    // Verify integrity and runtime probes clean status
    if (rasp_vault_verify() != 1) {
        // Integrity check failed or threat detected
        return -1;
    }

    // Execute sensitive logic securely
    return 42;
}
```

---

## 6. Threat Actions & Behavior Summary

| Configuration Mode | Action Behavior |
| :--- | :--- |
| `RASP_ACTION_EXIT` | Immediately terminates process via raw inline syscall (`raw_exit_process(1)`) when a threat or tampering is detected. |
| `RASP_ACTION_IGNORE` | Logs threats without immediately terminating the app (useful for debugging/telemetry). |
| `AppProtect.setTriggerCheck(false)` | Disarms threat enforcement exit triggers temporarily. |
