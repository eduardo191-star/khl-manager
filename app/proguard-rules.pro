# Keep the JS bridge methods accessed from module WebUIs via reflection.
-keepclassmembers class com.khlsu.manager.ui.modules.WebUiBridge {
    @android.webkit.JavascriptInterface <methods>;
}
-keepclassmembers class com.khlsu.manager.ui.modules.WebUiDownloadBridge {
    @android.webkit.JavascriptInterface <methods>;
}
