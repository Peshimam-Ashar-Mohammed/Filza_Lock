package com.filza.lock.windows;

import com.filza.lock.model.AclSnapshot;
import com.filza.lock.model.FilesystemInfo;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.WString;
import com.sun.jna.platform.win32.Advapi32;
import com.sun.jna.platform.win32.Advapi32Util;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.WinBase;
import com.sun.jna.platform.win32.WinDef;
import com.sun.jna.platform.win32.WinError;
import com.sun.jna.platform.win32.WinNT;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.PointerByReference;
import com.sun.jna.win32.StdCallLibrary;
import com.sun.jna.win32.W32APIOptions;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Instant;

/**
 * Native Windows NTFS ACL implementation using JNA (Advapi32 / Kernel32).
 *
 * Security model notes:
 * - Captures exact original security descriptor (Owner, Group, DACL) as SDDL.
 * - Applies a protected DACL denying data/execute/delete/child-delete rights to the current user SID
 *   while retaining READ_CONTROL, WRITE_DAC, and FILE_READ_ATTRIBUTES so FilzaLock can verify and
 *   restore permissions without requesting elevation.
 * - Standard Lock is NOT encryption and does NOT protect against Administrators,
 *   owners running icacls/takeown, or offline disk access.
 */
public final class WindowsAclService implements FileProtectionProvider {
    private static final Logger log = LoggerFactory.getLogger(WindowsAclService.class);

    // SDDL revision 1
    private static final int SDDL_REVISION_1 = 1;

    // Security information flags
    private static final int OWNER_SECURITY_INFORMATION = 0x00000001;
    private static final int GROUP_SECURITY_INFORMATION = 0x00000002;
    private static final int DACL_SECURITY_INFORMATION = 0x00000004;
    private static final int PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;
    private static final int UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000;

    // SE_FILE_OBJECT = 1
    private static final int SE_FILE_OBJECT = 1;

    // Win32 file attribute for symlinks/junctions/reparse points
    private static final int FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;

    // Access mask denied to current user:
    // FILE_READ_DATA(0x1) | FILE_WRITE_DATA(0x2) | FILE_APPEND_DATA(0x4) | FILE_READ_EA(0x8) |
    // FILE_WRITE_EA(0x10) | FILE_EXECUTE(0x20) | FILE_DELETE_CHILD(0x40) | FILE_WRITE_ATTRIBUTES(0x100) |
    // DELETE(0x10000) = 0x0001017F
    private static final String DENY_DATA_MASK = "0x0001017F";

    // Access mask explicitly kept for owner-side inspection and non-elevated ACL restoration:
    // READ_CONTROL(0x20000) | WRITE_DAC(0x40000) | FILE_READ_ATTRIBUTES(0x80) = 0x00060080
    private static final String KEEP_CONTROL_MASK = "0x00060080";

    private static final String LIMITATION_NOTICE =
            "Standard Lock is a convenience access-control layer using Windows NTFS ACLs (NOT encryption and NOT a hard security boundary). "
                    + "Because the file owner implicitly retains WRITE_DAC on NTFS (and FilzaLock keeps READ_CONTROL/WRITE_DAC for non-elevated restoration), "
                    + "the SAME Windows user can restore permissions with icacls/Set-Acl or Explorer's Security tab without the FilzaLock PIN. "
                    + "Administrators and offline disk access can also bypass it. Use Encrypted Vault (AES-256-GCM) for real confidentiality.";

    private interface Advapi32Ext extends StdCallLibrary {
        Advapi32Ext INSTANCE = Native.load("advapi32", Advapi32Ext.class, W32APIOptions.DEFAULT_OPTIONS);

        int GetNamedSecurityInfoW(
                WString pObjectName,
                int objectType,
                int securityInfo,
                PointerByReference ppsidOwner,
                PointerByReference ppsidGroup,
                PointerByReference ppDacl,
                PointerByReference ppSacl,
                PointerByReference ppSecurityDescriptor
        );

        int SetNamedSecurityInfoW(
                WString pObjectName,
                int objectType,
                int securityInfo,
                Pointer psidOwner,
                Pointer psidGroup,
                Pointer pDacl,
                Pointer pSacl
        );

        boolean ConvertSecurityDescriptorToStringSecurityDescriptorW(
                Pointer securityDescriptor,
                int requestedStringSDRevision,
                int securityInformation,
                PointerByReference stringSecurityDescriptor,
                IntByReference stringSecurityDescriptorLen
        );

        boolean ConvertStringSecurityDescriptorToSecurityDescriptorW(
                WString stringSecurityDescriptor,
                int stringSDRevision,
                PointerByReference securityDescriptor,
                IntByReference securityDescriptorSize
        );

        boolean GetSecurityDescriptorDacl(
                Pointer pSecurityDescriptor,
                WinDef.BOOLByReference lpbDaclPresent,
                PointerByReference pDacl,
                WinDef.BOOLByReference lpbDaclDefaulted
        );

        boolean GetSecurityDescriptorControl(
                Pointer pSecurityDescriptor,
                WinDef.WORDByReference pControl,
                IntByReference lpdwRevision
        );
    }

    @Override
    public boolean isSupportedPlatform() {
        return WindowsFilesystemUtil.isWindows();
    }

    @Override
    public FilesystemInfo inspectFilesystem(Path path) {
        return WindowsFilesystemUtil.detectFilesystem(path);
    }

    @Override
    public boolean isReparsePointOrSymlink(Path path) {
        if (path == null) return false;
        if (Files.isSymbolicLink(path)) return true;
        if (!isSupportedPlatform()) return false;
        int attrs = Kernel32.INSTANCE.GetFileAttributes(path.toAbsolutePath().normalize().toString());
        if (attrs == WinBase.INVALID_FILE_ATTRIBUTES) {
            return false;
        }
        return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }

    @Override
    public String getCurrentUserSid() {
        if (!isSupportedPlatform()) {
            throw new WindowsProtectionException("Windows ACL operations require Windows.");
        }
        Advapi32Util.Account account = Advapi32Util.getAccountByName(System.getProperty("user.name"));
        if (account == null || account.sidString == null || account.sidString.isBlank()) {
            throw new WindowsProtectionException("Unable to resolve current Windows user SID.");
        }
        return account.sidString;
    }

    @Override
    public AclSnapshot captureSnapshot(Path path) {
        ensureSupported(path);
        Path norm = path.toAbsolutePath().normalize();
        FilesystemInfo fs = inspectFilesystem(norm);
        if (!fs.supportsNtfsAcls()) {
            throw new WindowsProtectionException(fs.reason());
        }
        if (isReparsePointOrSymlink(norm)) {
            throw new WindowsProtectionException(
                    "Symbolic links, junctions, and reparse points are not supported for Standard Lock.");
        }

        PointerByReference ownerRef = new PointerByReference();
        PointerByReference groupRef = new PointerByReference();
        PointerByReference daclRef = new PointerByReference();
        PointerByReference sdRef = new PointerByReference();

        int infoFlags = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        int rc = Advapi32Ext.INSTANCE.GetNamedSecurityInfoW(
                new WString(norm.toString()),
                SE_FILE_OBJECT,
                infoFlags,
                ownerRef,
                groupRef,
                daclRef,
                null,
                sdRef
        );
        if (rc != WinError.ERROR_SUCCESS) {
            throw new WindowsProtectionException(
                    "Failed to capture NTFS security descriptor (Win32 error " + rc + ") for " + norm);
        }

        Pointer sd = sdRef.getValue();
        try {
            String ownerSid = convertSidToString(ownerRef.getValue());
            String daclSddl = sdToSddl(sd, DACL_SECURITY_INFORMATION);
            String fullSddl = sdToSddl(sd, infoFlags);

            // SE_DACL_PROTECTED = 0x1000
            WinDef.WORDByReference controlRef = new WinDef.WORDByReference();
            IntByReference revRef = new IntByReference();
            boolean inheritanceProtected = false;
            if (Advapi32Ext.INSTANCE.GetSecurityDescriptorControl(sd, controlRef, revRef)) {
                inheritanceProtected = (controlRef.getValue().intValue() & 0x1000) != 0;
            }
            if (!inheritanceProtected && daclSddl != null && daclSddl.startsWith("D:P")) {
                inheritanceProtected = true;
            }

            String currentSid = getCurrentUserSid();
            return new AclSnapshot(fullSddl, ownerSid, inheritanceProtected, currentSid, fs.filesystemName(), Instant.now());
        } finally {
            if (sd != null) {
                Kernel32.INSTANCE.LocalFree(sd);
            }
        }
    }

    @Override
    public void applyRestrictiveAcl(Path path, boolean isDirectory, AclSnapshot snapshot) {
        ensureSupported(path);
        Path norm = path.toAbsolutePath().normalize();
        if (isReparsePointOrSymlink(norm)) {
            throw new WindowsProtectionException("Refusing to modify ACL on symlink or reparse point: " + norm);
        }
        if (WindowsFilesystemUtil.isProtectedSystemRoot(norm)) {
            throw new WindowsProtectionException("Refusing to lock a protected Windows system or root directory: " + norm);
        }

        String userSid = (snapshot.userSid() != null && !snapshot.userSid().isBlank())
                ? snapshot.userSid()
                : getCurrentUserSid();

        String flags = isDirectory ? "OICI" : "";
        // Deny data/exec/delete access to current user; keep READ_CONTROL + WRITE_DAC + FILE_READ_ATTRIBUTES;
        // preserve SYSTEM full access so OS maintenance remains healthy.
        String lockSddl = String.format(
                "D:P(D;%s;%s;;;%s)(A;%s;%s;;;%s)(A;%s;FA;;;SY)",
                flags, DENY_DATA_MASK, userSid,
                flags, KEEP_CONTROL_MASK, userSid,
                flags
        );

        applyDaclFromSddl(norm, lockSddl, true);
        log.info("Applied restrictive NTFS ACL to {}", norm);
    }

    @Override
    public void restoreSnapshot(Path path, AclSnapshot snapshot) {
        ensureSupported(path);
        if (snapshot == null || snapshot.sddl() == null || snapshot.sddl().isBlank()) {
            throw new WindowsProtectionException("No valid ACL snapshot available for restoration.");
        }
        Path norm = path.toAbsolutePath().normalize();
        applyDaclFromSddl(norm, snapshot.sddl(), snapshot.inheritanceProtected());
        log.info("Restored original NTFS ACL for {}", norm);
    }

    @Override
    public boolean verifyLocked(Path path, boolean isDirectory, AclSnapshot snapshot) {
        if (!isSupportedPlatform()) return false;
        Path norm = path.toAbsolutePath().normalize();
        if (!Files.exists(norm, LinkOption.NOFOLLOW_LINKS)) return false;

        try {
            PointerByReference sdRef = new PointerByReference();
            int rc = Advapi32Ext.INSTANCE.GetNamedSecurityInfoW(
                    new WString(norm.toString()),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    null, null, null, null, sdRef
            );
            if (rc != WinError.ERROR_SUCCESS) {
                return false;
            }
            Pointer sd = sdRef.getValue();
            try {
                String currentDacl = sdToSddl(sd, DACL_SECURITY_INFORMATION);
                String userSid = (snapshot.userSid() != null && !snapshot.userSid().isBlank())
                        ? snapshot.userSid()
                        : getCurrentUserSid();
                if (currentDacl == null) return false;
                // Check for protected DACL and our deny ACE referencing the user SID
                boolean hasDenyAce = currentDacl.contains("(D;") && currentDacl.contains(userSid);
                return hasDenyAce;
            } finally {
                if (sd != null) Kernel32.INSTANCE.LocalFree(sd);
            }
        } catch (Exception e) {
            log.warn("verifyLocked failed for {}: {}", norm, e.getMessage());
            return false;
        }
    }

    @Override
    public boolean verifyAccessible(Path path, boolean isDirectory) {
        Path norm = path.toAbsolutePath().normalize();
        if (!Files.exists(norm, LinkOption.NOFOLLOW_LINKS)) return false;
        try {
            if (isDirectory) {
                try (var stream = Files.list(norm)) {
                    stream.findFirst();
                }
            } else {
                try (var in = Files.newInputStream(norm)) {
                    in.read();
                }
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public String getLimitationNotice() {
        return LIMITATION_NOTICE;
    }

    private void applyDaclFromSddl(Path path, String sddl, boolean protectInheritance) {
        PointerByReference sdRef = new PointerByReference();
        if (!Advapi32Ext.INSTANCE.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                new WString(sddl), SDDL_REVISION_1, sdRef, null)) {
            int err = Kernel32.INSTANCE.GetLastError();
            throw new WindowsProtectionException("Failed to parse SDDL descriptor (Win32 error " + err + ")");
        }

        Pointer sd = sdRef.getValue();
        try {
            WinDef.BOOLByReference daclPresent = new WinDef.BOOLByReference();
            WinDef.BOOLByReference daclDefaulted = new WinDef.BOOLByReference();
            PointerByReference daclRef = new PointerByReference();

            if (!Advapi32Ext.INSTANCE.GetSecurityDescriptorDacl(sd, daclPresent, daclRef, daclDefaulted)
                    || !daclPresent.getValue().booleanValue()) {
                throw new WindowsProtectionException("Parsed security descriptor contains no DACL.");
            }

            int secInfo = DACL_SECURITY_INFORMATION |
                    (protectInheritance ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION);

            int rc = Advapi32Ext.INSTANCE.SetNamedSecurityInfoW(
                    new WString(path.toString()),
                    SE_FILE_OBJECT,
                    secInfo,
                    null,
                    null,
                    daclRef.getValue(),
                    null
            );
            if (rc != WinError.ERROR_SUCCESS) {
                throw new WindowsProtectionException(
                        "Failed to apply NTFS ACL (Win32 error " + rc + ") to " + path
                                + ". Verify ownership and that no process holds an incompatible handle.");
            }
        } finally {
            if (sd != null) {
                Kernel32.INSTANCE.LocalFree(sd);
            }
        }
    }

    private String sdToSddl(Pointer sd, int securityInfo) {
        PointerByReference sddlPtr = new PointerByReference();
        IntByReference lenRef = new IntByReference();
        boolean ok = Advapi32Ext.INSTANCE.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd, SDDL_REVISION_1, securityInfo, sddlPtr, lenRef);
        if (!ok) {
            int err = Kernel32.INSTANCE.GetLastError();
            throw new WindowsProtectionException("Failed to convert security descriptor to SDDL (Win32 error " + err + ")");
        }
        Pointer ptr = sddlPtr.getValue();
        try {
            return ptr.getWideString(0);
        } finally {
            Kernel32.INSTANCE.LocalFree(ptr);
        }
    }

    private String convertSidToString(Pointer sidPtr) {
        if (sidPtr == null) return "";
        PointerByReference strPtr = new PointerByReference();
        if (!Advapi32.INSTANCE.ConvertSidToStringSid(new WinNT.PSID(sidPtr), strPtr)) {
            return "";
        }
        Pointer ptr = strPtr.getValue();
        try {
            return ptr.getWideString(0);
        } finally {
            Kernel32.INSTANCE.LocalFree(ptr);
        }
    }

    private void ensureSupported(Path path) {
        if (!isSupportedPlatform()) {
            throw new WindowsProtectionException("Standard Lock NTFS ACL protection is only supported on Windows.");
        }
        if (path == null || !Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new WindowsProtectionException("Target path does not exist: " + path);
        }
    }
}
