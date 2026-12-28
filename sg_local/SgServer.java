import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidARM64Emulator;
import com.github.unidbg.linux.ARM64SyscallHandler;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.linux.android.dvm.*;
import com.github.unidbg.linux.android.dvm.api.ClassLoader;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.memory.Memory;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * 本地 SG 签名服务：unidbg 模拟 libsgmainso-6.8.260602.so，
 * 等价 UC 浏览器 ucapi.invoke("spam.sign", {text, salt})：
 *   sign = "03e9" + signRequest(appKey="1001", INPUT=text+salt, requestType=1, authCode="0001")
 * HTTP 接口与 python sign_server 完全一致：
 *   POST /sign   {"text":"...","salt":"..."} -> {"ok":true,"sign":"03e9..."}
 *   GET  /status -> {"ok":true,"mode":"local-unidbg",...}
 */
public class SgServer extends AbstractJni {
    static final String PKG = "com.UCMobile";
    static final String APK_PATH = "/data/app/com.UCMobile-1/base.apk";
    static final String DATA_DIR = "/data/user/0/" + PKG;
    static final String DEFAULT_SALT = "sy5th908xb9bmgiz2ssy0cykzezkq1jf";
    static final String PREFIX = "03e9"; // hex(short("1001"))
    static final Object LOCK = new Object();

    // fake filesystem root for host
    static String DIR_HOST = System.getProperty("sg.dir", System.getProperty("user.dir"));
    static String ROOT_HOST = System.getProperty("sg.root", DIR_HOST + "/android_root");

    static String CFG_UTDID = envOr("SG_UTDID", "YOUR_DEVICE_UTDID");
    static volatile String CUR_UTDID = CFG_UTDID;
    static String CFG_NICK = envOr("SG_NICK", "");
    static String CFG_ANDROID_ID = envOr("SG_ANDROID_ID", "0000000000000000");
    static String CFG_FREE_STORAGE = envOr("SG_FREE_STORAGE", "50000000000");
    static String CFG_GLOBAL_USER_DATA = envOr("SG_GLOBAL_USER_DATA", "");
    static String envOr(String k, String d) { String v = System.getenv(k); return v == null ? d : v; }
    static AndroidEmulator emulator;
    static final Map<String, String> SP_UNIFIED = new HashMap<>();
    static volatile Long FORCED_TIME_MS = null;
    static volatile Integer FORCED_PID = null;
    static {
        String fp = System.getenv("SG_FAKE_PID");
        if (fp != null && !fp.isEmpty()) {
            try { FORCED_PID = Integer.parseInt(fp); } catch (Throwable t) {}
        }
    }
    static {
        String ft = System.getenv("SG_FAKE_TIME_MS");
        if (ft != null && !ft.isEmpty()) {
            try { FORCED_TIME_MS = Long.parseLong(ft); } catch (Throwable t) {}
        }
    }
    public static void setTimeMs(Long ms) { FORCED_TIME_MS = ms; }
    static int traceCount = 0;
    static boolean TRACE = System.getenv("SG_TRACE") != null;
    static VM vm;
    static DvmClass jniLib;
    static Map<String, Object> FIELDS = new HashMap<>();

    static String fldSig(DvmField f) {
        return (f.getDvmClass() == null ? "" : f.getDvmClass().getName()) + "->" + f.getFieldName() + ":" + f.getFieldType();
    }

    @Override
    public DvmObject<?> newObject(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
        String sig = dvmMethod.getSignature();
        if (sig.startsWith("java/util/HashMap-><init>")) return dvmClass.newObject(new HashMap<>());
        if (sig.startsWith("java/util/LinkedHashMap-><init>")) return dvmClass.newObject(new LinkedHashMap<>());
        if (sig.startsWith("java/util/Hashtable-><init>")) return dvmClass.newObject(new Hashtable<>());
        if (sig.startsWith("java/util/ArrayList-><init>")) return dvmClass.newObject(new ArrayList<>());
        if (sig.startsWith("java/util/HashSet-><init>")) return dvmClass.newObject(new LinkedHashSet<>());
        if (sig.startsWith("java/lang/StringBuilder-><init>")) {
            String init = "";
            try {
                DvmObject<?> a0 = varArg.getObjectArg(0);
                if (a0 != null) init = String.valueOf(a0.getValue());
            } catch (Throwable t) {}
            return dvmClass.newObject(new StringBuilder(init));
        }
        if (sig.startsWith("java/lang/StringBuffer-><init>")) {
            String init = "";
            try {
                DvmObject<?> a0 = varArg.getObjectArg(0);
                if (a0 != null) init = String.valueOf(a0.getValue());
            } catch (Throwable t) {}
            return dvmClass.newObject(new StringBuffer(init));
        }
        if (sig.startsWith("java/lang/Integer-><init>(I)V")) return dvmClass.newObject(varArg.getIntArg(0));
        if (sig.startsWith("java/lang/Boolean-><init>(Z)V")) return dvmClass.newObject(varArg.getIntArg(0) != 0);
        if (sig.startsWith("java/lang/String-><init>")) {
            try { DvmObject<?> a0 = varArg.getObjectArg(0); return new StringObject(vm, a0 == null ? null : String.valueOf(a0.getValue())); } catch (Throwable t) { return new StringObject(vm, ""); }
        }
        if (sig.startsWith("java/io/File-><init>")) {
            String p = null;
            try {
                DvmObject<?> a0 = varArg.getObjectArg(0);
                if (a0 != null) p = String.valueOf(a0.getValue());
                if (sig.contains("File;Ljava/lang/String;")) {
                    DvmObject<?> a1 = varArg.getObjectArg(1);
                    if (a1 != null) p = (p == null ? "" : p) + "/" + a1.getValue();
                }
            } catch (Throwable t) {}
            return dvmClass.newObject(p == null ? "/" : p);
        }
        if (sig.startsWith("com/alibaba/wireless/security/open/SecException->")) {
            try { emulator.getUnwinder().unwind(); } catch (Throwable t) { System.out.println("[SECEX] unwind err " + t); }
            try {
                long lr = emulator.getContext().getLR();
                long fp = emulator.getContext().getLongByReg(29);
                StringBuilder sb = new StringBuilder("[SECEX] lr=" + Long.toHexString(lr-0x40000000L));
                for (int i = 0; i < 16 && fp > 0x1000; i++) {
                    byte[] b = emulator.getBackend().mem_read(fp, 16);
                    long nfp = 0, lr2 = 0;
                    for (int k = 0; k < 8; k++) nfp |= ((long) (b[k] & 0xff)) << (8 * k);
                    for (int k = 0; k < 8; k++) lr2 |= ((long) (b[8 + k] & 0xff)) << (8 * k);
                    sb.append(" <- ").append(Long.toHexString(lr2 - 0x40000000L));
                    fp = nfp;
                }
                System.out.println(sb);
            } catch (Throwable t) { System.out.println("[SECEX] bt err " + t); }
            String msg = null; int code = 0;
            try { msg = varArg.getObjectArg(0) == null ? null : String.valueOf(varArg.getObjectArg(0).getValue()); } catch (Throwable t) {}
            try { code = varArg.getIntArg(1); } catch (Throwable t) {}
            System.out.println("[SecException] msg=" + msg + " code=" + code);
            return dvmClass.newObject(new int[]{code});
        }
        try { return super.newObject(vm, dvmClass, dvmMethod, varArg); }
        catch (UnsupportedOperationException e) { System.out.println("[UNKNOWN-new] " + e.getMessage()); return null; }
    }

    @Override
    public DvmObject<?> getObjectField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField) {
        String sig = fldSig(dvmField);
        if (sig.contains("nativeLibraryDir")) return new StringObject(vm, "/data/app/com.UCMobile-1/lib/arm64");
        if (sig.contains("PackageInfo->packageName")) return new StringObject(vm, PKG);
        if (sig.contains("PackageInfo->versionName")) return new StringObject(vm, "19.3.6.1572");
        if (sig.contains("sourceDir") || sig.contains("publicSourceDir")) return new StringObject(vm, APK_PATH);
        if (sig.contains("->dataDir")) return new StringObject(vm, DATA_DIR);
        if (sig.contains("packageName") || sig.contains("processName")) return new StringObject(vm, PKG);
        if (sig.contains("ApplicationInfo->className") || sig.contains("ApplicationInfo->taskAffinity")) return new StringObject(vm, PKG);
        try { return super.getObjectField(vm, dvmObject, dvmField); } catch (Throwable e) { return null; }
    }

    @Override public int getStaticIntField(BaseVM vm, DvmClass c, DvmField f) {
        String k = fldSig(f);
        if (k.contains("Build$VERSION->SDK_INT")) return 29;
        try { return super.getStaticIntField(vm, c, f); } catch (Throwable e) { return ((Number) FIELDS.getOrDefault(k, 0)).intValue(); }
    }
    @Override public int getIntField(BaseVM vm, DvmObject<?> o, DvmField f) {
        String k = fldSig(f);
        try { return super.getIntField(vm, o, f); } catch (Throwable e) { return ((Number) FIELDS.getOrDefault(k, 0)).intValue(); }
    }
    @Override public void setStaticIntField(BaseVM vm, DvmClass c, DvmField f, int v) {
        FIELDS.put(fldSig(f), v);
        try { super.setStaticIntField(vm, c, f, v); } catch (Throwable e) {}
    }
    @Override public void setIntField(BaseVM vm, DvmObject<?> o, DvmField f, int v) {
        FIELDS.put(fldSig(f), v);
    }
    @Override public long getStaticLongField(BaseVM vm, DvmClass c, DvmField f) {
        String k = fldSig(f);
        try { return super.getStaticLongField(vm, c, f); } catch (Throwable e) { return ((Number) FIELDS.getOrDefault(k, 0L)).longValue(); }
    }
    @Override public long getLongField(BaseVM vm, DvmObject<?> o, DvmField f) {
        String k = fldSig(f);
        try { return super.getLongField(vm, o, f); } catch (Throwable e) { return ((Number) FIELDS.getOrDefault(k, 0L)).longValue(); }
    }
    @Override public void setStaticLongField(BaseVM vm, DvmClass c, DvmField f, long v) {
        FIELDS.put(fldSig(f), v);
        try { super.setStaticLongField(vm, c, f, v); } catch (Throwable e) {}
    }
    @Override public void setLongField(BaseVM vm, DvmObject<?> o, DvmField f, long v) { FIELDS.put(fldSig(f), v); }
    @Override public boolean getStaticBooleanField(BaseVM vm, DvmClass c, DvmField f) {
        String k = fldSig(f);
        try { return super.getStaticBooleanField(vm, c, f); } catch (Throwable e) { return Boolean.TRUE.equals(FIELDS.get(k)); }
    }
    @Override public boolean getBooleanField(BaseVM vm, DvmObject<?> o, DvmField f) {
        String k = fldSig(f);
        try { return super.getBooleanField(vm, o, f); } catch (Throwable e) { return Boolean.TRUE.equals(FIELDS.get(k)); }
    }
    @Override public void setStaticBooleanField(BaseVM vm, DvmClass c, DvmField f, boolean v) {
        FIELDS.put(fldSig(f), v);
        try { super.setStaticBooleanField(vm, c, f, v); } catch (Throwable e) {}
    }
    @Override public void setBooleanField(BaseVM vm, DvmObject<?> o, DvmField f, boolean v) { FIELDS.put(fldSig(f), v); }
    @Override public DvmObject<?> getStaticObjectField(BaseVM vm, DvmClass c, DvmField f) {
        String k = fldSig(f);
        if (k.contains("android/os/Build->")) {
            String fld = k.substring(k.indexOf("->") + 2, k.indexOf(":"));
            if (fld.equals("MODEL")) return new StringObject(vm, "MI 8 UD");
            if (fld.equals("MANUFACTURER")) return new StringObject(vm, "Xiaomi");
            if (fld.equals("BRAND")) return new StringObject(vm, "Xiaomi");
            if (fld.equals("DEVICE")) return new StringObject(vm, "cepheus");
            if (fld.equals("PRODUCT")) return new StringObject(vm, "cepheus");
            if (fld.equals("HARDWARE")) return new StringObject(vm, "qcom");
            if (fld.equals("BOARD")) return new StringObject(vm, "cepheus");
            if (fld.equals("ID")) return new StringObject(vm, "QKQ1.190828.002");
            if (fld.equals("DISPLAY")) return new StringObject(vm, "QKQ1.190828.002");
            if (fld.equals("FINGERPRINT")) return new StringObject(vm, "Xiaomi/cepheus/cepheus:10/QKQ1.190828.002/V11.0.3.0.QEACNXM:user/release-keys");
            if (fld.equals("TAGS")) return new StringObject(vm, "release-keys");
            if (fld.equals("TYPE")) return new StringObject(vm, "user");
            if (fld.equals("HOST")) return new StringObject(vm, "c3-miui-ota-bd147");
            if (fld.equals("USER")) return new StringObject(vm, "builder");
            if (fld.equals("RADIO")) return new StringObject(vm, "unknown");
            if (fld.equals("SERIAL")) return new StringObject(vm, "unknown");
        }
        if (k.contains("Build$VERSION->RELEASE")) return new StringObject(vm, "10");
        if (k.contains("Build$VERSION->CODENAME")) return new StringObject(vm, "REL");
        if (k.contains("Build$VERSION->INCREMENTAL")) return new StringObject(vm, "V11.0.3.0.QEACNXM");
        try { return super.getStaticObjectField(vm, c, f); } catch (Throwable e) { return null; }
    }
    @Override public void setStaticObjectField(BaseVM vm, DvmClass c, DvmField f, DvmObject<?> v) {
        FIELDS.put(fldSig(f), v);
        try { super.setStaticObjectField(vm, c, f, v); } catch (Throwable e) {}
    }
    @Override public void setObjectField(BaseVM vm, DvmObject<?> o, DvmField f, DvmObject<?> v) { FIELDS.put(fldSig(f), v); }
    @Override public byte getByteField(BaseVM vm, DvmObject<?> o, DvmField f) {
        String k = fldSig(f);
        try { return super.getByteField(vm, o, f); } catch (Throwable e) { return ((Number) FIELDS.getOrDefault(k, (byte) 0)).byteValue(); }
    }
    @Override public float getFloatField(BaseVM vm, DvmObject<?> o, DvmField f) {
        String k = fldSig(f);
        try { return super.getFloatField(vm, o, f); } catch (Throwable e) { return ((Number) FIELDS.getOrDefault(k, 0f)).floatValue(); }
    }
    @Override public void setFloatField(BaseVM vm, DvmObject<?> o, DvmField f, float v) { FIELDS.put(fldSig(f), v); }
    @Override public void setDoubleField(BaseVM vm, DvmObject<?> o, DvmField f, double v) { FIELDS.put(fldSig(f), v); }
    @Override public void setStaticFloatField(BaseVM vm, DvmClass c, DvmField f, float v) { FIELDS.put(fldSig(f), v); }
    @Override public void setStaticDoubleField(BaseVM vm, DvmClass c, DvmField f, double v) { FIELDS.put(fldSig(f), v); }

    static DvmObject<?> wrap(VM vm, Object v) {
        if (v == null) return null;
        if (v instanceof DvmObject) return (DvmObject<?>) v;
        if (v instanceof String) return new StringObject(vm, (String) v);
        if (v instanceof Boolean) return vm.resolveClass("java/lang/Boolean").newObject(v);
        if (v instanceof Integer) return vm.resolveClass("java/lang/Integer").newObject(v);
        if (v instanceof Long) return vm.resolveClass("java/lang/Long").newObject(v);
        if (v instanceof byte[]) return new ByteArray(vm, (byte[]) v);
        return vm.resolveClass("java/lang/Object").newObject(v);
    }

    @Override
    public DvmObject<?> callStaticObjectMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
        String sign = dvmMethod.getSignature();
        if (sign.contains("getMainPluginClassLoader") || sign.contains("getMainPluginParentClassLoader")) {
            return new ClassLoader(vm, "dalvik/system/PathClassLoader");
        }
        if (sign.contains("SecurityBodyAdapter->doAdapter")) {
            int i = varArg.getIntArg(0);
            String r = i == 6 ? "100" : (i == 8 ? "1" : "0");
            if (TRACE) System.out.println("[ADAPTER] doAdapter(" + i + ") = " + r);
            return new StringObject(vm, r);
        }
        if (sign.contains("DeviceInfoCapturer->doCommandForString")) {
            int i = varArg.getIntArg(0);
            String r;
            switch (i) {
                case 0: r = "1"; break;                       // wifi feature
                case 121: r = CFG_NICK; break;                // 账号昵称
                case 122: r = PKG; break;                     // packageName
                case 123: r = "19.3.6.1572"; break;           // versionName
                case 126: r = "unknown"; break;               // m341(64)
                case 130: r = CFG_ANDROID_ID; break;          // Settings.Secure android_id
                case 135: r = CUR_UTDID; break;               // UTDevice.getUtdid
                case 146: r = CFG_FREE_STORAGE; break;        // 可用存储
                case 147: r = CFG_GLOBAL_USER_DATA; break;    // getGlobalUserData
                default: r = ""; break;
            }
            if (TRACE) System.out.println("[ADAPTER] doCommandForString(" + i + ") = " + r);
            return new StringObject(vm, r);
        }
        if (sign.contains("SPUtility2->readFromSPUnified")) {
            String name = String.valueOf(varArg.getObjectArg(0).getValue());
            String key = String.valueOf(varArg.getObjectArg(1).getValue());
            DvmObject<?> d = varArg.getObjectArg(2);
            String def = d == null || d.getValue() == null ? "" : String.valueOf(d.getValue());
            String r = SP_UNIFIED.getOrDefault(name + "_" + key, def);
            if (TRACE) System.out.println("[SP] read " + name + "/" + key + " -> " + r);
            return new StringObject(vm, r);
        }
        if (sign.contains("java/lang/Thread->currentThread")) {
            return vm.resolveClass("java/lang/Thread").newObject(Thread.currentThread());
        }
        try { return super.callStaticObjectMethod(vm, dvmClass, dvmMethod, varArg); }
        catch (UnsupportedOperationException e) { System.out.println("[UNKNOWN-static-obj] " + e.getMessage()); return null; }
    }

    @Override public int callStaticIntMethod(BaseVM vm, DvmClass c, DvmMethod m, VarArg a) {
        String sig = m.getSignature();
        if (sig.contains("SPUtility2->saveToFileUnifiedForNative")) {
            String name = String.valueOf(a.getObjectArg(0).getValue());
            String key = String.valueOf(a.getObjectArg(1).getValue());
            DvmObject<?> v = a.getObjectArg(2);
            String val = v == null ? "" : String.valueOf(v.getValue());
            SP_UNIFIED.put(name + "_" + key, val);
            if (TRACE) System.out.println("[SP] save " + name + "/" + key + " = " + val);
            return 0;
        }
        try { return super.callStaticIntMethod(vm, c, m, a); }
        catch (UnsupportedOperationException e) { System.out.println("[UNKNOWN-static-int] " + e.getMessage()); return 0; }
    }
    @Override public long callStaticLongMethod(BaseVM vm, DvmClass c, DvmMethod m, VarArg a) {
        try { return super.callStaticLongMethod(vm, c, m, a); }
        catch (UnsupportedOperationException e) { System.out.println("[UNKNOWN-static-long] " + e.getMessage()); return 0L; }
    }
    @Override public boolean callStaticBooleanMethod(BaseVM vm, DvmClass c, DvmMethod m, VarArg a) {
        try { return super.callStaticBooleanMethod(vm, c, m, a); }
        catch (UnsupportedOperationException e) { System.out.println("[UNKNOWN-static-bool] " + e.getMessage()); return false; }
    }
    @Override public void callStaticVoidMethod(BaseVM vm, DvmClass c, DvmMethod m, VarArg a) {
        try { super.callStaticVoidMethod(vm, c, m, a); }
        catch (UnsupportedOperationException e) { System.out.println("[UNKNOWN-static-void] " + e.getMessage()); }
    }
    @Override public void callVoidMethod(BaseVM vm, DvmObject<?> o, DvmMethod m, VarArg a) {
        try { super.callVoidMethod(vm, o, m, a); }
        catch (UnsupportedOperationException e) { System.out.println("[UNKNOWN-void] " + e.getMessage()); }
    }

    @Override
    public DvmObject<?> callObjectMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg) {
        String sig = dvmMethod.getSignature();
        Object val = dvmObject == null ? null : dvmObject.getValue();
        if (TRACE && traceCount++ < 600) System.out.println("[CO] " + sig + " | obj=" + (val == null ? "null" : String.valueOf(val).substring(0, Math.min(80, String.valueOf(val).length()))));
        if (sig.contains("PackageManager->getPackageInfo")) {
            if (TRACE) System.out.println("[PM] getPackageInfo -> stub");
            return vm.resolveClass("android/content/pm/PackageInfo").newObject("packageinfo");
        }
        if (sig.contains("ClassLoader->loadClass") || sig.contains("ClassLoader->findClass")) {
            Object a0 = varArg.getObjectArg(0) == null ? null : varArg.getObjectArg(0).getValue();
            if (TRACE) System.out.println("[CL] " + sig + " -> " + a0);
            if (a0 != null) return vm.resolveClass(String.valueOf(a0).replace('.', '/'));
            return null;
        }
        try {
            if (sig.startsWith("android/content/Context->") || sig.startsWith("android/content/ContextWrapper->")) {
                String m = sig.substring(sig.indexOf("->") + 2, sig.indexOf("("));
                if (m.equals("getPackageCodePath") || m.equals("getPackageResourcePath")) return new StringObject(vm, APK_PATH);
                if (m.equals("getPackageName")) return new StringObject(vm, PKG);
                if (m.equals("getApplicationContext") || m.equals("getBaseContext")) return dvmObject;
                if (m.equals("getFilesDir") || m.equals("getDataDir")) return vm.resolveClass("java/io/File").newObject(DATA_DIR + "/files");
                if (m.equals("getCacheDir") || m.equals("getCodeCacheDir")) return vm.resolveClass("java/io/File").newObject(DATA_DIR + "/cache");
                if (m.equals("getNoBackupFilesDir")) return vm.resolveClass("java/io/File").newObject(DATA_DIR + "/no_backup");
                if (m.equals("getPackageManager")) return vm.resolveClass("android/content/pm/PackageManager").newObject("pm");
                if (m.equals("getApplicationInfo")) return vm.resolveClass("android/content/pm/ApplicationInfo").newObject("appinfo");
                if (m.equals("getContentResolver")) return vm.resolveClass("android/content/ContentResolver").newObject("cr");
                if (m.equals("getClassLoader")) return null;
                if (m.equals("getMainLooper")) return vm.resolveClass("android/os/Looper").newObject("looper");
                if (m.equals("getDir")) return vm.resolveClass("java/io/File").newObject(DATA_DIR + "/" + varArg.getObjectArg(1).getValue());
                if (m.startsWith("check") || m.startsWith("verify")) return vm.resolveClass("java/lang/Integer").newObject(0);
                if (m.equals("getExternalFilesDir") || m.equals("getExternalCacheDir")) return vm.resolveClass("java/io/File").newObject("/sdcard/Android/data/" + PKG + "/files");
            }
            if (sig.startsWith("java/io/File->") && val instanceof String) {
                String p = (String) val;
                String m = sig.substring(sig.indexOf("->") + 2, sig.indexOf("("));
                File hf = resolveHostFile(p);
                if (m.equals("getAbsolutePath") || m.equals("getPath") || m.equals("getCanonicalPath") || m.equals("toString")) return new StringObject(vm, p);
                if (m.equals("getName")) { int i = p.lastIndexOf('/'); return new StringObject(vm, i >= 0 ? p.substring(i + 1) : p); }
                if (m.equals("exists")) return vm.resolveClass("java/lang/Boolean").newObject(hf.exists());
                if (m.equals("isDirectory")) return vm.resolveClass("java/lang/Boolean").newObject(hf.isDirectory());
                if (m.equals("isFile")) return vm.resolveClass("java/lang/Boolean").newObject(hf.isFile());
                if (m.equals("length")) return vm.resolveClass("java/lang/Long").newObject(hf.isFile() ? hf.length() : 0L);
                if (m.equals("mkdir") || m.equals("mkdirs")) return vm.resolveClass("java/lang/Boolean").newObject(hf.mkdirs() || hf.isDirectory());
                if (m.equals("createNewFile")) { if (hf.getParentFile() != null) hf.getParentFile().mkdirs(); return vm.resolveClass("java/lang/Boolean").newObject(hf.createNewFile()); }
                if (m.equals("getParent") || m.equals("getParentFile")) {
                    int i = p.lastIndexOf('/'); String par = i > 0 ? p.substring(0, i) : "/";
                    return m.equals("getParent") ? new StringObject(vm, par) : vm.resolveClass("java/io/File").newObject(par);
                }
                if (m.equals("listFiles")) {
                    String[] l = hf.list();
                    if (l == null) return null;
                    DvmObject<?>[] o = new DvmObject[l.length];
                    for (int i = 0; i < l.length; i++) o[i] = vm.resolveClass("java/io/File").newObject(p + "/" + l[i]);
                    return new ArrayObject(o);
                }
                if (m.equals("getAbsoluteFile")) return vm.resolveClass("java/io/File").newObject(p);
                if (m.equals("canRead") || m.equals("canWrite")) return vm.resolveClass("java/lang/Boolean").newObject(true);
                if (m.equals("delete")) return vm.resolveClass("java/lang/Boolean").newObject(hf.delete());
            }
            if (val instanceof StringBuilder || val instanceof StringBuffer) {
                String m = sig.substring(sig.indexOf("->") + 2, sig.indexOf("("));
                if (m.equals("toString")) return new StringObject(vm, val.toString());
                if (m.equals("append")) {
                    Object a0 = varArg.getObjectArg(0) == null ? null : varArg.getObjectArg(0).getValue();
                    if (val instanceof StringBuilder) ((StringBuilder) val).append(a0);
                    else ((StringBuffer) val).append(a0);
                    return dvmObject;
                }
                if (m.equals("length")) return vm.resolveClass("java/lang/Integer").newObject(((CharSequence) val).length());
            }
            if (val instanceof Map) {
                Map<Object, Object> m = (Map<Object, Object>) val;
                if (sig.endsWith("keySet()Ljava/util/Set;")) return vm.resolveClass("java/util/Set").newObject(new LinkedHashSet<>(m.keySet()));
                if (sig.contains("->get(Ljava/lang/Object;)Ljava/lang/Object;")) {
                    Object k = varArg.getObjectArg(0).getValue();
                    return wrap(vm, m.get(k));
                }
                if (sig.contains("->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;")) {
                    Object k = varArg.getObjectArg(0).getValue();
                    Object v = varArg.getObjectArg(1).getValue();
                    return wrap(vm, m.put(k, v));
                }
                if (sig.endsWith("size()I")) return vm.resolveClass("java/lang/Integer").newObject(m.size());
                if (sig.endsWith("isEmpty()Z")) return vm.resolveClass("java/lang/Boolean").newObject(m.isEmpty());
                if (sig.contains("containsKey")) { Object k = varArg.getObjectArg(0).getValue(); return vm.resolveClass("java/lang/Boolean").newObject(m.containsKey(k)); }
            }
            if (val instanceof Collection) {
                Collection<?> s = (Collection<?>) val;
                if (sig.endsWith("iterator()Ljava/util/Iterator;")) return vm.resolveClass("java/util/Iterator").newObject(s.iterator());
                if (sig.endsWith("size()I")) return vm.resolveClass("java/lang/Integer").newObject(s.size());
                if (sig.endsWith("toArray()[Ljava/lang/Object;")) {
                    Object[] arr = s.toArray();
                    DvmObject<?>[] objs = new DvmObject[arr.length];
                    for (int i = 0; i < arr.length; i++) objs[i] = wrap(vm, arr[i]);
                    return new ArrayObject(objs);
                }
            }
            if (val instanceof Iterator) {
                Iterator<?> it = (Iterator<?>) val;
                if (sig.endsWith("next()Ljava/lang/Object;")) return wrap(vm, it.next());
            }
            if (val instanceof Map.Entry) {
                Map.Entry<?, ?> e = (Map.Entry<?, ?>) val;
                if (sig.endsWith("getKey()Ljava/lang/Object;")) return wrap(vm, e.getKey());
                if (sig.endsWith("getValue()Ljava/lang/Object;")) return wrap(vm, e.getValue());
            }
            if (sig.startsWith("java/lang/StackTraceElement->")) {
                String mn = sig.substring(sig.indexOf("->") + 2, sig.indexOf("("));
                String[] fr = String.valueOf(val).split(":", -1);
                String cls = fr.length > 1 ? fr[1] : "", meth = fr.length > 2 ? fr[2] : "", file = fr.length > 3 ? fr[3] : "", line = fr.length > 4 ? fr[4] : "0";
                if (mn.equals("getClassName")) return new StringObject(vm, cls);
                if (mn.equals("getMethodName")) return new StringObject(vm, meth);
                if (mn.equals("getFileName")) return new StringObject(vm, file);
                if (mn.equals("getLineNumber")) return vm.resolveClass("java/lang/Integer").newObject(Integer.parseInt(line));
                if (mn.equals("isNativeMethod")) return vm.resolveClass("java/lang/Boolean").newObject(false);
                if (mn.equals("toString")) return new StringObject(vm, cls + "." + meth + "(" + file + ":" + line + ")");
            }
            if (val instanceof Thread) {
                String m = sig.substring(sig.indexOf("->") + 2, sig.indexOf("("));
                if (m.equals("getStackTrace")) {
                    String cfg = System.getenv("SG_STACK");
                    if (cfg == null) cfg = "com.uc.browser.InnerUCMobile:onCreate:InnerUCMobile.java:123";
                    String[] frames = cfg.split(";");
                    DvmObject<?>[] els = new DvmObject<?>[frames.length];
                    for (int i = 0; i < frames.length; i++) els[i] = vm.resolveClass("java/lang/StackTraceElement").newObject("STE:" + frames[i]);
                    return new ArrayObject(els);
                }
                if (m.equals("getName")) return new StringObject(vm, "main");
                if (m.equals("getId")) return vm.resolveClass("java/lang/Long").newObject(((Thread) val).threadId());
                if (m.equals("isAlive")) return vm.resolveClass("java/lang/Boolean").newObject(true);
            }
            if (val instanceof String) {
                String s = (String) val;
                if (sig.endsWith("toString()Ljava/lang/String;")) return new StringObject(vm, s);
                if (sig.startsWith("java/lang/String->getBytes")) return new ByteArray(vm, s.getBytes("UTF-8"));
                if (sig.contains("java/lang/String->equals(Ljava/lang/Object;)Z")) {
                    Object o = varArg.getObjectArg(0).getValue();
                    return vm.resolveClass("java/lang/Boolean").newObject(s.equals(o));
                }
            }
        } catch (Exception e) {
            System.out.println("[JNI-obj] handler error " + e);
        }
        try { return super.callObjectMethod(vm, dvmObject, dvmMethod, varArg); }
        catch (UnsupportedOperationException e) { System.out.println("[UNKNOWN-obj] " + e.getMessage()); return null; }
    }

    @Override public boolean callBooleanMethod(BaseVM vm, DvmObject<?> o, DvmMethod m, VarArg a) {
        String sig = m.getSignature();
        Object val = o.getValue();
        if (val instanceof Iterator && sig.endsWith("hasNext()Z")) return ((Iterator<?>) val).hasNext();
        if (val instanceof Boolean) return (Boolean) val;
        try { return super.callBooleanMethod(vm, o, m, a); }
        catch (UnsupportedOperationException e) { System.out.println("[UNKNOWN-bool] " + e.getMessage()); return false; }
    }
    @Override public int callIntMethod(BaseVM vm, DvmObject<?> o, DvmMethod m, VarArg a) {
        Object val = o.getValue();
        if (m.getSignature().startsWith("java/lang/StackTraceElement->getLineNumber")) {
            String[] fr = String.valueOf(val).split(":", -1);
            try { return Integer.parseInt(fr[fr.length - 1]); } catch (Throwable t) { return 1; }
        }
        if (val instanceof Number) return ((Number) val).intValue();
        try { return super.callIntMethod(vm, o, m, a); }
        catch (UnsupportedOperationException e) { System.out.println("[UNKNOWN-int] " + e.getMessage()); return 0; }
    }
    @Override public long callLongMethod(BaseVM vm, DvmObject<?> o, DvmMethod m, VarArg a) {
        Object val = o.getValue();
        if (val instanceof Number) return ((Number) val).longValue();
        try { return super.callLongMethod(vm, o, m, a); }
        catch (UnsupportedOperationException e) { System.out.println("[UNKNOWN-long] " + e.getMessage()); return 0L; }
    }

    static File resolveHostFile(String path) {
        String p = path;
        while (p.startsWith("/")) p = p.substring(1);
        return new File(ROOT_HOST, p);
    }

    static Object call(int cmd, Object... args) {
        DvmObject<?>[] objs = new DvmObject[args.length];
        for (int i = 0; i < args.length; i++) objs[i] = wrap(vm, args[i]);
        ArrayObject arr = new ArrayObject(objs);
        DvmObject<?> ret = jniLib.callStaticJniMethodObject(emulator, "doCommandNative(I[Ljava/lang/Object;)Ljava/lang/Object;", cmd, arr);
        return ret == null ? null : ret.getValue();
    }

    static void init() throws Exception {
        emulator = new AndroidARM64Emulator(PKG, new File(ROOT_HOST), Collections.emptyList()) {
            @Override
            public int getPid() {
                Integer p = FORCED_PID;
                return p != null ? p : super.getPid();
            }
            @Override
            protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
                return new ARM64SyscallHandler(svcMemory) {
                    @Override
                    protected long currentTimeMillis() {
                        Long f = FORCED_TIME_MS;
                        return f != null ? f : super.currentTimeMillis();
                    }
                    @Override
                    protected int clock_gettime(Emulator<?> emu) {
                        Long f = FORCED_TIME_MS;
                        if (f == null) return super.clock_gettime(emu);
                        com.github.unidbg.arm.context.RegisterContext ctx = emu.getContext();
                        com.github.unidbg.pointer.UnidbgPointer tp = ctx.getPointerArg(1);
                        if (tp != null) {
                            tp.setLong(0, f / 1000L);
                            tp.setLong(8, (f % 1000L) * 1000000L);
                        }
                        return 0;
                    }
                };
            }
        };
        Memory memory = emulator.getMemory();
        memory.setLibraryResolver(new AndroidResolver(23));
        emulator.getSyscallHandler().addIOResolver(new IOResolver<AndroidFileIO>() {
            @Override
            public FileResult<AndroidFileIO> resolve(Emulator<AndroidFileIO> emu, String pathname, int oflags) {
                return null;
            }
        });
        vm = emulator.createDalvikVM(new File(DIR_HOST + "/assets/uc_plus_sg.apk"));
        vm.setJni(new SgServer());
        vm.setVerbose(System.getenv("SG_VERBOSE") != null);
        DalvikModule dm = vm.loadLibrary(new File(DIR_HOST + "/lib/libsgmainso-6.8.260602.so"), true);
        dm.callJNI_OnLoad(emulator);
        jniLib = vm.resolveClass("com/taobao/wireless/security/adapter/JNICLibrary");

        DvmObject<?> ctx = vm.resolveClass("android/content/Context").newObject("ctx");
        DvmObject<?> plugin = vm.resolveClass("com/alibaba/wireless/security/mainplugin/SecurityGuardMainPlugin").newObject("plugin");
        Object r1 = call(10101, ctx,
                vm.resolveClass("java/lang/Integer").newObject(3),
                "",
                "/data/user/0/" + PKG + "/app_SGLib",
                "",
                PKG,
                "19.3.6.1572",
                "10",
                PKG,
                vm.resolveClass("java/lang/Integer").newObject(0),
                plugin);
        System.out.println("[sg] 10101 => " + r1);
        Object r2 = call(10102, "main", "6.8.260602", "/data/app/" + PKG + "-1/lib/arm64/libsgmainso-6.8.260602.so");
        System.out.println("[sg] 10102 => " + r2);
    }

    static String sign(String text, String salt) {
        return signWithKey("1001", text, salt);
    }

    static String signWithKey(String appKey, String text, String salt) {
        synchronized (LOCK) {
            String input = text + (salt == null ? "" : salt);
            HashMap<String, String> map = new HashMap<>();
            map.put("INPUT", input);
            Object r = call(10401,
                    vm.resolveClass("java/util/HashMap").newObject(map),
                    appKey,
                    vm.resolveClass("java/lang/Integer").newObject(1),
                    "0001",
                    Boolean.FALSE);
            if (r == null) throw new IllegalStateException("SG returned null (sign failed)");
            String prefix = String.format("%04x", Integer.parseInt(appKey) & 0xffff);
            return prefix + r;
        }
    }


    /** SG 10601 = IStaticDataEncryptComponent.staticBinarySafe{En,De}cryptNoB64
     *  doCommand(10601, [op(1=enc,2=dec), i(16), mode(0=NoB64), keyName, byte[] data, authCode]) */
    static byte[] sg10601(int op, int i, int mode, String str, byte[] data, String auth) {
        synchronized (LOCK) {
            Object r = call(10601, op, i, mode, str, data, auth);
            if (r == null) throw new IllegalStateException("SG 10601 returned null");
            if (r instanceof byte[]) return (byte[]) r;
            if (r instanceof ByteArray) return ((ByteArray) r).getValue();
            throw new IllegalStateException("SG 10601 returned " + r.getClass().getName());
        }
    }

    /** kps = Base64( 00 04 || staticBinarySafeEncryptNoB64(16, "4", plain, "0001") )
     *  plain = "token=" + ut + "&uid=" + uid + "&nickname=" + nickname */
    static String buildKps(String token, String uid, String nickname) {
        String plain = "token=" + token + "&uid=" + uid + "&nickname=" + (nickname == null ? "" : nickname);
        byte[] plainBytes = plain.getBytes(StandardCharsets.UTF_8);
        byte[] cipher = sg10601(1, 16, 0, "4", plainBytes, "0001");
        byte[] out = new byte[2 + cipher.length];
        out[0] = 0; out[1] = 4;
        System.arraycopy(cipher, 0, out, 2, cipher.length);
        return Base64.getEncoder().encodeToString(out);
    }

    static String decodeKps(String kpsB64) {
        byte[] all = Base64.getDecoder().decode(kpsB64);
        int s = ((all[0] & 0xff) << 8) | (all[1] & 0xff);
        byte[] cipher = Arrays.copyOfRange(all, 2, all.length);
        String key = String.valueOf(s);
        byte[] plain = sg10601(2, 16, 0, key, cipher, "0001");
        return new String(plain, StandardCharsets.UTF_8);
    }


    /** 通用: 00 03 || SG 解密/加密 (i 默认 16) ; keyName 默认取前缀 short */
    static byte[] sgDecRaw(byte[] all, int i) {
        int sh = ((all[0] & 0xff) << 8) | (all[1] & 0xff);
        byte[] cipher = Arrays.copyOfRange(all, 2, all.length);
        return sg10601(2, i, 0, String.valueOf(sh), cipher, "0001");
    }

    static byte[] sgEncRaw(byte[] plain, int i, String keyName) {
        return sg10601(1, i, 0, keyName, plain, "0001");
    }

    static int extractJsonInt(String body, String key, int dflt) {
        String needle = "\"" + key + "\"";
        int i = body.indexOf(needle);
        if (i < 0) return dflt;
        i = body.indexOf(':', i + needle.length());
        if (i < 0) return dflt;
        i++;
        while (i < body.length() && Character.isWhitespace(body.charAt(i))) i++;
        int j = i;
        while (j < body.length() && Character.isDigit(body.charAt(j))) j++;
        if (j == i) return dflt;
        try { return Integer.parseInt(body.substring(i, j)); } catch (Throwable t) { return dflt; }
    }

    static String toHex(byte[] b) {
        char[] hexc = "0123456789abcdef".toCharArray();
        StringBuilder sb = new StringBuilder();
        for (byte x : b) { sb.append(hexc[(x >> 4) & 0xf]).append(hexc[x & 0xf]); }
        return sb.toString();
    }

    static String jsonEscape(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') sb.append('\\').append(c);
            else if (c == '\n') sb.append("\\n");
            else if (c == '\r') sb.append("\\r");
            else if (c == '\t') sb.append("\\t");
            else if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
            else sb.append(c);
        }
        return sb.toString();
    }

    static String extractJsonString(String body, String key) {
        // naive json string extractor: "key" : "..."
        String needle = "\"" + key + "\"";
        int i = body.indexOf(needle);
        if (i < 0) return null;
        i = body.indexOf(':', i + needle.length());
        if (i < 0) return null;
        i++;
        while (i < body.length() && Character.isWhitespace(body.charAt(i))) i++;
        if (i >= body.length() || body.charAt(i) != '"') return null;
        i++;
        StringBuilder sb = new StringBuilder();
        while (i < body.length()) {
            char c = body.charAt(i);
            if (c == '\\' && i + 1 < body.length()) {
                char n = body.charAt(i + 1);
                if (n == 'n') sb.append('\n');
                else if (n == 'r') sb.append('\r');
                else if (n == 't') sb.append('\t');
                else if (n == 'u' && i + 5 < body.length()) {
                    sb.append((char) Integer.parseInt(body.substring(i + 2, i + 6), 16));
                    i += 6;
                    continue;
                } else sb.append(n);
                i += 2;
            } else if (c == '"') break;
            else { sb.append(c); i++; }
        }
        return sb.toString();
    }

    static String encodeURIComponent(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder();
        byte[] bs = s.getBytes(StandardCharsets.UTF_8);
        for (byte b : bs) {
            int c = b & 0xff;
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '-' || c == '_' || c == '.' || c == '!' || c == '~' || c == '*' || c == '\'' || c == '(' || c == ')') {
                sb.append((char) c);
            } else {
                sb.append('%');
                sb.append(Character.toUpperCase(Character.forDigit((c >> 4) & 0xf, 16)));
                sb.append(Character.toUpperCase(Character.forDigit(c & 0xf, 16)));
            }
        }
        return sb.toString();
    }

    static long extractJsonLong(String body, String key, long dflt) {
        String needle = "\"" + key + "\"";
        int i = body.indexOf(needle);
        if (i < 0) return dflt;
        i = body.indexOf(':', i + needle.length());
        if (i < 0) return dflt;
        i++;
        while (i < body.length() && (Character.isWhitespace(body.charAt(i)) || body.charAt(i) == '"')) i++;
        int j = i;
        if (j < body.length() && body.charAt(j) == '-') j++;
        while (j < body.length() && Character.isDigit(body.charAt(j))) j++;
        if (j == i) return dflt;
        try { return Long.parseLong(body.substring(i, j)); } catch (Throwable t) { return dflt; }
    }

    /** security.miniwua 核心：等价 cg1.f.d(text, api) -> IUnifiedSecurityComponent.getSecurityFactors
     *  输入 utdid(=mt/UTDevice utdid), text(默认=utdid), api; timeSec 可选(固定秒级时间戳用于复现测试)
     *  返回 8 个头的 raw 值（未 URL 编码）。 */
    static synchronized Map<String, String> miniwua(String utdid, String text, String api, Long timeSec) {
        if (utdid == null) utdid = CFG_UTDID;
        if (text == null || text.isEmpty()) text = utdid;
        if (api == null || api.isEmpty()) api = "/task/triggerTask";
        long sec = timeSec != null ? timeSec : System.currentTimeMillis() / 1000L;
        Long oldTime = FORCED_TIME_MS;
        String oldUtdid = CUR_UTDID;
        FORCED_TIME_MS = sec * 1000L;
        CUR_UTDID = utdid;
        try {
            Object r = call(70102, "21711551", text, Boolean.FALSE, 0, api, null, null, null, null, null, 0, 0);
            if (!(r instanceof Map)) throw new IllegalStateException("SG 70102 returned " + r);
            Map<?, ?> m = (Map<?, ?>) r;
            Map<String, String> out = new LinkedHashMap<>();
            out.put("x-sign", str(m.get("x-sign")));
            out.put("x-sgext", str(m.get("x-sgext")));
            out.put("x-mini-wua", str(m.get("x-mini-wua")));
            out.put("x-umt", str(m.get("x-umt")));
            out.put("x-appkey", "21711551");
            out.put("x-pv", "6.3");
            out.put("x-t", String.valueOf(sec));
            out.put("x-bx-version", "");
            return out;
        } finally {
            FORCED_TIME_MS = oldTime;
            CUR_UTDID = oldUtdid;
        }
    }

    static String str(Object o) { return o == null ? "" : String.valueOf(o); }

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "18099"));
        System.out.println("[sg] initializing unidbg ...");
        long t0 = System.currentTimeMillis();
        init();
        System.out.println("[sg] initialized in " + (System.currentTimeMillis() - t0) + " ms");
        // warm-up + self-test
        long t1 = System.currentTimeMillis();
        String s = sign("a", "x");
        System.out.println("[sg] warmup sign('a','x') = " + s + " (" + (System.currentTimeMillis() - t1) + " ms)");
        System.out.println("[sg] expect                   = 03e9880f853beef194b2df3bc635985231ddd387d659");
        try {
            synchronized (LOCK) {
                call(10103);
                call(10104);
                call(70101, "", 0);
            }
            System.out.println("[sg] plugins init (10103/10104/70101) ok");
        } catch (Throwable t) { System.out.println("[sg] plugins init err " + t); }

        String kpsTest = System.getenv("SG_KPS_TEST");
        if (kpsTest != null && !kpsTest.isEmpty()) {
            System.out.println("[kps] input  = " + kpsTest);
            try {
                String plain = decodeKps(kpsTest);
                System.out.println("[kps] decrypt= " + plain);
                System.out.println("[kps] 10601 dec ok");
            } catch (Throwable t) { System.out.println("[kps] ERR " + t); t.printStackTrace(System.out); }
            System.out.flush();
            System.exit(0);
        }
        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", port), 0);
        server.createContext("/", new HttpHandler() {
            @Override
            public void handle(HttpExchange ex) throws IOException {
                String path = ex.getRequestURI().getPath();
                String method = ex.getRequestMethod();
                String resp;
                int code = 200;
                try {
                    if (path.startsWith("/status")) {
                        resp = "{\"ok\":true,\"mode\":\"local-unidbg\",\"pending\":0}";
                    } else if (path.startsWith("/sign") && method.equalsIgnoreCase("POST")) {
                        byte[] bodyBytes = ex.getRequestBody().readAllBytes();
                        String body = new String(bodyBytes, StandardCharsets.UTF_8);
                        String text = extractJsonString(body, "text");
                        String salt = extractJsonString(body, "salt");
                        String appkey = extractJsonString(body, "appkey");
                        if (appkey == null || appkey.isEmpty()) appkey = "1001";
                        boolean rawMode = body.contains("\"raw\"") || body.contains("\"appkey\"");
                        if (!rawMode && (salt == null || salt.isEmpty())) salt = DEFAULT_SALT;
                        if (salt == null) salt = "";
                        long ts = System.currentTimeMillis();
                        String sign = signWithKey(appkey, text == null ? "" : text, salt);
                        System.out.println("[sg] /sign text_len=" + (text == null ? 0 : text.length()) + " -> " + sign + " (" + (System.currentTimeMillis() - ts) + " ms)");
                        resp = "{\"ok\":true,\"sign\":\"" + jsonEscape(sign) + "\"}";
                    } else if (path.startsWith("/sgdec") && method.equalsIgnoreCase("POST")) {
                        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                        String b64 = extractJsonString(body, "data");
                        byte[] all = Base64.getDecoder().decode(b64 == null ? "" : b64);
                        int i = extractJsonInt(body, "i", 16);
                        byte[] plain = sgDecRaw(all, i);
                        String txt;
                        try { txt = new String(plain, StandardCharsets.UTF_8); } catch (Throwable t) { txt = Base64.getEncoder().encodeToString(plain); }
                        String hex = toHex(plain);
                        resp = "{\"ok\":true,\"text\":\"" + jsonEscape(txt) + "\",\"hex\":\"" + hex + "\"}";
                    } else if (path.startsWith("/sgenc") && method.equalsIgnoreCase("POST")) {
                        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                        String txt = extractJsonString(body, "text");
                        String key = extractJsonString(body, "key"); if (key == null) key = "3";
                        byte[] plain = (txt == null ? "" : txt).getBytes(StandardCharsets.UTF_8);
                        int i = extractJsonInt(body, "i", 16);
                        byte[] cipher = sgEncRaw(plain, i, key);
                        byte[] out = new byte[2 + cipher.length];
                        out[0] = (byte) ((Integer.parseInt(key) >> 8) & 0xff);
                        out[1] = (byte) (Integer.parseInt(key) & 0xff);
                        System.arraycopy(cipher, 0, out, 2, cipher.length);
                        resp = "{\"ok\":true,\"data\":\"" + Base64.getEncoder().encodeToString(out) + "\"}";
                    } else if (path.startsWith("/kps") && method.equalsIgnoreCase("POST")) {
                        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                        String token = extractJsonString(body, "token");
                        String uid = extractJsonString(body, "uid");
                        String nickname = extractJsonString(body, "nickname");
                        long ts = System.currentTimeMillis();
                        String kps = buildKps(token == null ? "" : token, uid == null ? "" : uid, nickname == null ? "" : nickname);
                        System.out.println("[sg] /kps uid=" + uid + " -> " + kps.substring(0, Math.min(24, kps.length())) + "... (" + (System.currentTimeMillis() - ts) + " ms)");
                        resp = "{\"ok\":true,\"kps\":\"" + jsonEscape(kps) + "\"}";
                    } else if (path.startsWith("/decrypt") && method.equalsIgnoreCase("POST")) {
                        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                        String data = extractJsonString(body, "data");
                        String plain = decodeKps(data == null ? "" : data);
                        resp = "{\"ok\":true,\"text\":\"" + jsonEscape(plain) + "\"}";
                    } else if (path.startsWith("/miniwua") && method.equalsIgnoreCase("POST")) {
                        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                        String utdid = extractJsonString(body, "utdid");
                        if (utdid == null || utdid.isEmpty()) utdid = extractJsonString(body, "mt");
                        String text = extractJsonString(body, "text");
                        String api = extractJsonString(body, "api");
                        long tsec = extractJsonLong(body, "time", -1L);
                        Long tArg = tsec > 0 ? Long.valueOf(tsec) : null;
                        long ts = System.currentTimeMillis();
                        Map<String, String> raw = miniwua(utdid, text, api, tArg);
                        StringBuilder hb = new StringBuilder("{");
                        StringBuilder rb = new StringBuilder("{");
                        boolean first = true;
                        for (Map.Entry<String, String> en : raw.entrySet()) {
                            String k = en.getKey(), v = en.getValue();
                            boolean encode = k.equals("x-sign") || k.equals("x-sgext") || k.equals("x-mini-wua") || k.equals("x-umt");
                            if (!first) { hb.append(","); rb.append(","); }
                            first = false;
                            hb.append("\"").append(k).append("\":\"").append(jsonEscape(encode ? encodeURIComponent(v) : v)).append("\"");
                            rb.append("\"").append(k).append("\":\"").append(jsonEscape(v)).append("\"");
                        }
                        hb.append("}"); rb.append("}");
                        System.out.println("[sg] /miniwua utdid=" + utdid + " api=" + api + " t=" + raw.get("x-t") + " (" + (System.currentTimeMillis() - ts) + " ms)");
                        resp = "{\"ok\":true,\"headers\":" + hb + ",\"raw\":" + rb + "}";
                    } else {
                        code = 404;
                        resp = "{\"ok\":false,\"msg\":\"not found\"}";
                    }
                } catch (Throwable t) {
                    code = 500;
                    resp = "{\"ok\":false,\"msg\":\"" + jsonEscape(t.getClass().getSimpleName() + ": " + t.getMessage()) + "\"}";
                }
                byte[] out = resp.getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
                ex.sendResponseHeaders(code, out.length);
                OutputStream os = ex.getResponseBody();
                os.write(out);
                os.close();
            }
        });
        server.setExecutor(java.util.concurrent.Executors.newFixedThreadPool(4));
        server.start();
        System.out.println("[sg] listening 0.0.0.0:" + port);
        System.out.flush();
    }
}
