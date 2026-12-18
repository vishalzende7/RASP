package com.vishal.rootdetection

import android.app.Application
import com.vishal.raspvault.AppProtect

class AppClass : Application() {
    init {
        System.loadLibrary("core")
    }

    override fun onCreate() {
        super.onCreate()

//        AppProtect.setTriggerCheck(false) //disable protection

        AppProtect(this).init(
            "root detection",
            packageName,
        )

        getKey()
    }

    external fun getKey(): Int
}