package at.libmatti.netflixed.morphe;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.util.Properties;

/**
 * Runtime helper for bundling GmsCore/MicroG (or other apps) inside the patched app.
 * Reads the bundled asset name/package from assets/libmatti_bundled.properties.
 */
@SuppressWarnings("unused")
public final class GmsCoreSupport {

    private static final String PROPERTIES_ASSET = "libmatti_bundled.properties";
    private static final String GMSCORE_DOWNLOAD_PAGE = "https://github.com/ReVanced/GmsCore/releases/latest";

    private GmsCoreSupport() {
    }

    public static Properties loadProperties(Context context) {
        Properties properties = new Properties();
        try (InputStream in = context.getAssets().open(PROPERTIES_ASSET)) {
            properties.load(in);
        } catch (Exception ignored) {
        }
        return properties;
    }

    public static String bundledPackageName(Context context) {
        Properties p = loadProperties(context);
        return p.getProperty("gmscore.package", p.getProperty("package", "app.revanced.android.gms"));
    }

    public static String bundledAssetPath(Context context) {
        Properties p = loadProperties(context);
        return p.getProperty("gmscore.asset", p.getProperty("asset", "gmscore.apk"));
    }

    public static String bundledFileName(Context context) {
        Properties p = loadProperties(context);
        return p.getProperty("gmscore.fileName", p.getProperty("fileName", "gmscore.apk"));
    }

    public static boolean isBundled(Context context) {
        try (InputStream in = context.getAssets().open(bundledAssetPath(context))) {
            return in.read() >= 0;
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean isGmsAvailable() {
        return true;
    }

    public static File extractBundledApk(Context context) {
        String assetPath = bundledAssetPath(context);
        String fileName = bundledFileName(context);
        File dir = new File(context.getCacheDir(), "bundled");
        File target = new File(dir, fileName);
        if (target.exists() && target.length() > 0) {
            return target;
        }
        dir.mkdirs();
        try (InputStream in = context.getAssets().open(assetPath);
             OutputStream out = new FileOutputStream(target)) {
            byte[] buffer = new byte[65536];
            int read;
            while ((read = in.read(buffer)) > 0) {
                out.write(buffer, 0, read);
            }
        } catch (Exception e) {
            return null;
        }
        return target;
    }

    public static boolean installBundledApk(Context context) {
        File apk = extractBundledApk(context);
        if (apk == null) {
            return false;
        }
        try {
            Uri uri;
            try {
                Class<?> provider = Class.forName("androidx.core.content.FileProvider");
                Method getUriForFile = provider.getMethod("getUriForFile", Context.class, String.class, File.class);
                uri = (Uri) getUriForFile.invoke(null, context, context.getPackageName() + ".fileprovider", apk);
            } catch (Throwable ignored) {
                uri = Uri.fromFile(apk);
            }
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(uri, "application/vnd.android.package-archive");
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_GRANT_READ_URI_PERMISSION);
            context.startActivity(intent);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** No-arg variant for runBefore hooks: resolves the current Application via ActivityThread. */
    public static void installBundledApk() {
        try {
            Class<?> activityThread = Class.forName("android.app.ActivityThread");
            Method currentApplication = activityThread.getMethod("currentApplication");
            Object app = currentApplication.invoke(null);
            if (app instanceof Context) {
                installBundledApk((Context) app);
            }
        } catch (Throwable ignored) {
        }
    }

    /** Initializes the bundled GmsCore integration (extracts the bundled APK). */
    public static void initGms() {
        try {
            Class<?> activityThread = Class.forName("android.app.ActivityThread");
            Method currentApplication = activityThread.getMethod("currentApplication");
            Object app = currentApplication.invoke(null);
            if (app instanceof Context) {
                extractBundledApk((Context) app);
            }
        } catch (Throwable ignored) {
        }
    }

    /** Custom hook target for replaceGoogleLoginWithGms; override via your own extension if needed. */
    public static void loginWithGms() {
        initGms();
    }

    private static Context currentApplication() {
        try {
            Class<?> activityThread = Class.forName("android.app.ActivityThread");
            Method currentApplication = activityThread.getMethod("currentApplication");
            Object app = currentApplication.invoke(null);
            if (app instanceof Context) {
                return (Context) app;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    public static boolean isPackageInstalled(Context context, String packageName) {
        try {
            return context.getPackageManager().getPackageInfo(packageName, 0) != null;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static boolean isGmsCoreInstalled(Context context) {
        String pkg = bundledPackageName(context);
        return isPackageInstalled(context, pkg)
                || isPackageInstalled(context, "com.google.android.gms")
                || isPackageInstalled(context, "app.revanced.android.gms");
    }

    public static void openGmsCoreDownloadPage(Context context) {
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(GMSCORE_DOWNLOAD_PAGE));
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context.startActivity(intent);
        } catch (Throwable ignored) {
        }
    }

    public static void finishApp() {
        try {
            android.os.Process.killProcess(android.os.Process.myPid());
        } catch (Throwable ignored) {
        }
        System.exit(0);
    }

    /**
     * Startup check used by enableGmscorePatch.
     * Bundled APK: only use it, do not install it.
     * No bundle: check installed GmsCore; if missing, open the ReVanced GmsCore
     * download page and close the app.
     */
    private static void ensureGmsCoreInternal(Context context) {
        if (context == null) {
            return;
        }
        if (isBundled(context)) {
            return;
        }
        if (isGmsCoreInstalled(context)) {
            return;
        }
        openGmsCoreDownloadPage(context);
        finishApp();
    }

    /** Single public static hook named ensureGmsCore. */
    public static void ensureGmsCore() {
        ensureGmsCoreInternal(currentApplication());
    }
}
