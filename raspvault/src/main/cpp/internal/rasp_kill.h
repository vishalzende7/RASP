//
// Created by Vishal on 17/12/26.
//

#ifndef ROOTDETECTION_RASP_KILL_H
#define ROOTDETECTION_RASP_KILL_H

namespace rasp {
    static inline void raw_exit_process(int code) {
#if defined(__aarch64__)
    register long x0 __asm__("x0") = code;
    register long x8 __asm__("x8") = 94; /* __NR_exit_group */
    __asm__ volatile("svc #0" : : "r"(x0), "r"(x8) : "memory");
#elif defined(__arm__)
        register long r0 __asm__("r0") = code;
   __asm__ volatile(
        "push {r7}\n"
        "mov r7, #248\n" /* __NR_exit_group */
        "svc #0\n"
        "pop {r7}\n"
        :
        : "r"(r0)
        : "memory"
    );
#elif defined(__x86_64__)
        __asm__ volatile("syscall" : : "a"(231), "D"(code) : "rcx", "r11", "memory");
#endif
        for (;;) {
            __builtin_trap();
        }
    }
}

#endif //ROOTDETECTION_RASP_KILL_H
