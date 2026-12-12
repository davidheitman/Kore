package org.xbmc.kore.ui.sections.localfile;


import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.net.wifi.WifiManager;
import android.provider.OpenableColumns;
import android.webkit.MimeTypeMap;

import org.xbmc.kore.utils.LogUtils;

import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.security.SecureRandom;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import fi.iki.elonen.NanoHTTPD;

import static android.content.Context.WIFI_SERVICE;


public class HttpApp extends NanoHTTPD {

    private HttpApp(Context context, int port) throws IOException {
        super(port);
        this.context = context;
        this.localFileLocationList = new LinkedList<>();
        this.localUriList = new LinkedList<>();
        this.token = generateToken();
        start(NanoHTTPD.SOCKET_READ_TIMEOUT, false);
        startIdleWatch();
    }

    private String generateToken() {
        StringBuilder token = new StringBuilder();

        SecureRandom sr = new SecureRandom();

        int TOKEN_LENGTH = 12;
        for (int i = 0; i < TOKEN_LENGTH; i++) {
            int n = sr.nextInt(26*2 + 10);
            if (n < 26) {
                n += 'A';
            } else if (n < 26*2) {
                n += 'a' - 26;
            } else {
                n += '0' - 26*2;
            }
            token.append((char) n);
        }

        return token.toString();
    }

    private final Context context;
    private final LinkedList<LocalFileLocation> localFileLocationList;
    private final LinkedList<Uri> localUriList;
    private int currentIndex;
    private boolean currentIsFile;
    private final String token;

    private final Response forbidden = newFixedLengthResponse(Response.Status.FORBIDDEN, "", "");

    /**
     * How long the server may sit with nothing to do before it goes away.
     *
     * It used to run until the process died. Sharing one file left a port open
     * on every interface for the rest of the session, still serving everything
     * shared since the app started, behind a token generated once and never
     * rotated. Anything on the same network that saw one link kept working
     * indefinitely.
     */
    private static final long IDLE_TIMEOUT_MS = 10 * 60 * 1000;
    private static final long IDLE_CHECK_MS = 60 * 1000;

    /**
     * Responses currently being read. Kodi streams a whole film through a
     * single chunked response without issuing another request, so going by
     * the time of the last request alone would pull the file out from under
     * playback. The count only reaches zero once nothing is being read.
     */
    private final AtomicInteger openResponses = new AtomicInteger(0);
    private volatile long lastActivity = System.currentTimeMillis();
    private ScheduledExecutorService idleWatch;

    /**
     * Set for good by shutdown(). A stopped instance never listens again, as
     * its token is the one every earlier link carries. Callers get the live
     * instance from getInstance() each time they share something.
     */
    private volatile boolean stopped = false;

    @Override
    public void start(int timeout, boolean daemon) throws IOException {
        if (stopped) {
            throw new IOException("this local file server has been shut down");
        }
        super.start(timeout, daemon);
    }

    @Override
    public Response serve(IHTTPSession session) {

        Map<String, List<String>> params = session.getParameters();
        if (localFileLocationList == null) {
            return forbidden;
        }

        List<String> lstToken = params.get("token");
        if (lstToken == null ||
            lstToken.get(0) == null ||
            !lstToken.get(0).equals(this.token)) {
            return forbidden;
        }

        FileInputStream fis;
        String mimeType = null;
        try {
            if (params.containsKey("number")) {
                int file_number = Integer.parseInt(params.get("number").get(0));

                LocalFileLocation localFileLocation = localFileLocationList.get(file_number);
                fis = new FileInputStream(localFileLocation.fullPath);
                mimeType = localFileLocation.getMimeType();
            } else if (params.containsKey("uri")) {
                int uri_number = Integer.parseInt(params.get("uri").get(0));
                Uri uri = localUriList.get(uri_number);

                try {
                    // ensure that we can read the URI's content, even if the component
                    // that originally provided this permission has died
                    context.grantUriPermission(context.getPackageName(), uri,
                                               Intent.FLAG_GRANT_READ_URI_PERMISSION);
                } catch (SecurityException e) {
                    LogUtils.LOGE(LogUtils.makeLogTag(HttpApp.class), e.toString());
                    return forbidden;
                }

                fis = (FileInputStream) context.getContentResolver().openInputStream(uri);
            } else {
                return forbidden;
            }
        } catch (FileNotFoundException e) {
            LogUtils.LOGW(LogUtils.makeLogTag(HttpApp.class), e.toString());
            return forbidden;
        }

        lastActivity = System.currentTimeMillis();
        openResponses.incrementAndGet();
        return newChunkedResponse(Response.Status.OK, mimeType, tracked(fis));
    }

    /**
     * Wraps the body so the server knows when it has finished being read.
     * NanoHTTPD closes the stream once the response is done, whether it
     * completed or the client went away.
     */
    private InputStream tracked(InputStream delegate) {
        return new FilterInputStream(delegate) {
            private boolean counted = true;

            @Override
            public void close() throws IOException {
                try {
                    super.close();
                } finally {
                    if (counted) {
                        counted = false;
                        openResponses.decrementAndGet();
                        lastActivity = System.currentTimeMillis();
                    }
                }
            }
        };
    }

    private synchronized void startIdleWatch() {
        if (idleWatch != null) {
            return;
        }
        idleWatch = Executors.newSingleThreadScheduledExecutor();
        idleWatch.scheduleWithFixedDelay(this::stopIfIdle,
                                         IDLE_CHECK_MS, IDLE_CHECK_MS, TimeUnit.MILLISECONDS);
    }

    private void stopIfIdle() {
        // Checked under the class monitor, which getInstance() also holds while
        // it marks the instance as in use, so a share that has just fetched
        // this instance can't have it shut down between the check and the stop.
        synchronized (HttpApp.class) {
            if (openResponses.get() > 0
                || System.currentTimeMillis() - lastActivity < IDLE_TIMEOUT_MS) {
                return;
            }
            shutdown();
        }
    }

    /**
     * Drops the port, the shared files and the token together, for good. The
     * next share builds a new instance through getInstance(), so links handed
     * out before this are dead even if someone kept one.
     */
    public void shutdown() {
        LogUtils.LOGD(LogUtils.makeLogTag(HttpApp.class), "stopping the idle local file server");

        // Class monitor first, then the instance one. getInstance() holds the
        // class monitor while the constructor runs, and the constructor takes
        // the instance monitor through startIdleWatch(), so taking them the
        // other way round here would be a lock order inversion between a
        // shutdown and a share starting at the same moment. The port is
        // released before the class monitor is, so a new instance built by
        // getInstance() can always bind it.
        ScheduledExecutorService watch;
        synchronized (HttpApp.class) {
            if (http_app == this) {
                http_app = null;
            }

            synchronized (this) {
                stopped = true;
                localFileLocationList.clear();
                localUriList.clear();
                watch = idleWatch;
                idleWatch = null;
            }

            stop();
        }
        // Last, and outside the monitor: this runs on the watch's own thread,
        // so shutting it down any earlier would interrupt the work in hand.
        if (watch != null) {
            watch.shutdown();
        }
    }

    public synchronized void addLocalFilePath(LocalFileLocation localFileLocation) {
        if (localFileLocationList.contains(localFileLocation)) {
            // Path already exists, get its index:
            currentIndex = localFileLocationList.indexOf(localFileLocation);
        } else {
            this.localFileLocationList.add(localFileLocation);
            currentIndex = localFileLocationList.size() - 1;
        }
        currentIsFile = true;
        lastActivity = System.currentTimeMillis();
    }

    public synchronized void addUri(Uri uri) {
        if (localUriList.contains(uri)) {
            currentIndex = localUriList.indexOf(uri);
        } else {
            this.localUriList.add(uri);
            currentIndex = localUriList.size() - 1;
        }
        currentIsFile = false;
        lastActivity = System.currentTimeMillis();
    }

    private String getIpAddress() throws UnknownHostException {
        WifiManager wm = (WifiManager) context.getApplicationContext().getSystemService(WIFI_SERVICE);
        byte[] byte_address = BigInteger.valueOf(wm.getConnectionInfo().getIpAddress()).toByteArray();
        // Reverse `byte_address`:
        for (int i = 0; i < byte_address.length/2; i++) {
            byte temp = byte_address[i];
            int j = byte_address.length - i - 1;
            if (j < 0)
                break;
            byte_address[i] = byte_address[j];
            byte_address[j] = temp;
        }
        InetAddress inet_address = InetAddress.getByAddress(byte_address);
        return inet_address.getHostAddress();
    }

    /**
     * Returns the link to the file or uri added last, or null if it can't be
     * served. A stopped instance always returns null and never starts again;
     * get the live one from getInstance() instead.
     */
    public synchronized String getLinkToFile() {
        if (stopped || !isAlive()) {
            return null;
        }
        String ip;
        try {
            ip = getIpAddress();
        } catch (UnknownHostException uhe) {
            return null;
        }
        lastActivity = System.currentTimeMillis();
        String path;
        if (currentIsFile) {
            String filename = localFileLocationList.get(currentIndex).fileName;
            path = Uri.encode(filename) + "?number=" + currentIndex;
        } else {
            String filename = getFileNameFromUri(localUriList.get(currentIndex));
            path = Uri.encode(filename) + "?uri=" + currentIndex;
        }
        return "http://" + ip + ":" + getListeningPort() + "/" + path + "&token=" + token;
    }

    private String getFileNameFromUri(Uri contentUri) {
        String fileName = "";
        // Let's parse the Uri to detect the filename:
        if (contentUri.toString().startsWith("content://")) {
            Cursor cursor = null;
            try {
                cursor = context.getContentResolver().query(contentUri, null, null, null, null);
                if (cursor != null && cursor.moveToFirst()) {
                    // Unrolled to prevent error on lint
                    int colIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                    if (colIdx >= 0)
                        fileName = cursor.getString(colIdx);
                }
            } finally {
                if (cursor != null)
                    cursor.close();
            }
        }

        return fileName;
    }

    private static HttpApp http_app = null;

    /**
     * Returns the running server, starting a new one if there is none. Call it
     * each time something is shared rather than keeping the result, since the
     * server shuts itself down once idle and a stopped instance stays stopped.
     */
    public static synchronized HttpApp getInstance(Context context, int port) throws IOException {
        if (http_app != null && !http_app.isAlive()) {
            http_app.shutdown();
        }
        if (http_app == null) {
            http_app = new HttpApp(context.getApplicationContext(), port);
        }
        http_app.lastActivity = System.currentTimeMillis();
        return http_app;
    }

}
