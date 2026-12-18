package com.vishal.protect;

import android.content.Context;

public  class AppProtect {
   public void init(Context appContext) {
        System.loadLibrary("protect");
       appProtect();
    }

    private void appProtect() {
        verifySysLoad();
    }

    private native String verifySysLoad();
}