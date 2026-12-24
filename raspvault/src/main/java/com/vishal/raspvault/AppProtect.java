package com.vishal.raspvault;

import android.content.Context;
import android.util.Log;

import java.lang.reflect.Field;

public final class AppProtect {

    private static native void loadConfig(Context context, String jEnv);
    private static native void initVerify(String n1, String n2);

    private static native void iSetTriggerCheck(boolean b1);

    public AppProtect(Context appContext) {
        //String env = (String)getAppBuildConfigField(appContext, "env");
        //Log.i("AppProtect", "env: "+env);
        loadConfig(appContext, "no-use");
    }

    public void init(String appName, String packageName){
        initVerify(appName, packageName);
    }

    public static void setTriggerCheck(boolean value) {
        iSetTriggerCheck(value);
    }

    private Object getAppBuildConfigField(Context context, String fieldName) {
        try {
            String className = context.getPackageName() + ".BuildConfig";
            Class<?> buildConfigClass = Class.forName(className);
            Field field = buildConfigClass.getField(fieldName);
            return field.get(null);
        } catch (Exception e) {
            e.printStackTrace();
            return null;
        }
    }
}