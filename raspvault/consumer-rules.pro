-keep class com.vishal.raspvault.AppProtect {
    native <methods>;
}

-keepclassmembers class *.BuildConfig {
    public static ** BUILD_TYPE;
    public static ** env;
}