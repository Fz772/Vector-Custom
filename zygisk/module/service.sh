# Extract the directory path and change directory 
MODDIR="${0%/*}"
cd "$MODDIR" || exit 1

# Detach stale wrapper bind-mounts left by a prior daemon or KernelSU soft reboot so VectorDaemon
# always opens the real stock ART dex2oat binary before remounting the wrapper.
for _p in \
    /apex/com.android.art/bin/dex2oat32 \
    /apex/com.android.art/bin/dex2oatd32 \
    /apex/com.android.art/bin/dex2oat64 \
    /apex/com.android.art/bin/dex2oatd64 \
    /apex/com.android.runtime/bin/dex2oat \
    /apex/com.android.runtime/bin/dex2oatd \
    /apex/com.android.runtime/bin/dex2oat64 \
    /apex/com.android.runtime/bin/dex2oatd64; do
    while grep -q " $_p " /proc/1/mountinfo 2>/dev/null; do
        /system/bin/nsenter -t 1 -m -- /system/bin/umount -l "$_p" 2>/dev/null || break
    done
    while grep -q " $_p " /proc/self/mountinfo 2>/dev/null; do
        /system/bin/umount -l "$_p" 2>/dev/null || break
    done
done

# A root manager runs this script with its own busybox, but a manual bootstrap has nothing in
# front of it except Android's utilities, so this is written for toybox's unshare: it makes a
# mount namespace with -m and takes no propagation flag. The namespace therefore marks its own
# root slave before handing over, which is what keeps the daemon's dex2oat bind-mounts out of
# the global one.
unshare -m /system/bin/sh -c '
    mount -o rslave none / || echo "vector: this mount namespace stays shared" >&2
    exec "$0" "$@"
' "$MODDIR/daemon" "$@" &
