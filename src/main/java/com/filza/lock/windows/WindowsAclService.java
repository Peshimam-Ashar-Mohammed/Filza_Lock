package com.filza.lock.windows;

import com.filza.lock.model.AclSnapshot;
import com.filza.lock.model.FilesystemInfo;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.Structure;
import com.sun.jna.WString;
import com.sun.jna.platform.win32.Advapi32;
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
import java.util.List;

/**
 * Native Windows NTFS ACL implementation using JNA (Advapi32 / Kernel32).
 *
 * Security engineering improvements:
 * - Resolves the authoritative current process token user SID via OpenProcessToken +
 *   GetTokenInformation(TokenUser) rather than guessing from Java user.name.
 * - Verifies applied ACLs by reading back and parsing the binary PACL (GetAclInformation + GetAce +
 *   EqualSid), checking AceType (ACCESS_DENIED_ACE_TYPE), exact denied access mask bits,
 *   SE_DACL_PROTECTED control bit, and OI/CI inheritance flags for directories — zero SDDL substring hacks.
 * - Uses extended-length Win32 path prefix (\\?\) automatically for paths >= 248 chars.
 *
 * Honest security boundary:
 * - Standard Lock is a convenience access-control layer, NOT encryption and NOT a hard boundary
 *   against the same Windows user (NTFS owners implicitly retain WRITE_DAC), Administrators, SYSTEM,
 *   or offline disk access. Use Encrypted Vault (AES-256-GCM) for real confidentiality.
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

    // Security descriptor control flags
    private static final int SE_DACL_PROTECTED = 0x1000;

    // SE_FILE_OBJECT = 1
    private static final int SE_FILE_OBJECT = 1;

    // Win32 file attribute for symlinks/junctions/reparse points
    private static final int FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;

    // Binary ACE constants
    private static final int ACCESS_ALLOWED_ACE_TYPE = 0x00;
    private static final int ACCESS_DENIED_ACE_TYPE = 0x01;
    private static final int OBJECT_INHERIT_ACE = 0x01;
    private static final int CONTAINER_INHERIT_ACE = 0x02;
    private static final int INHERIT_ONLY_ACE = 0x08;
    private static final int ACL_SIZE_INFORMATION_CLASS = 2;

    // Access mask denied to target user:
    // FILE_READ_DATA(0x1) | FILE_WRITE_DATA(0x2) | FILE_APPEND_DATA(0x4) | FILE_READ_EA(0x8) |
    // FILE_WRITE_EA(0x10) | FILE_EXECUTE(0x20) | FILE_DELETE_CHILD(0x40) | FILE_WRITE_ATTRIBUTES(0x100) |
    // DELETE(0x10000) = 0x0001017F
    public static final int DENY_DATA_MASK_INT = 0x0001017F;
    private static final String DENY_DATA_MASK = "0x0001017F";

    // Access mask kept explicitly for owner inspection / non-elevated restoration:
    // READ_CONTROL(0x20000) | WRITE_DAC(0x40000) | FILE_READ_ATTRIBUTES(0x80) = 0x00060080
    private static final String KEEP_CONTROL_MASK = "0x00060080";

    private static final String LIMITATION_NOTICE =
            "Standard Lock is a convenience access-control layer using Windows NTFS ACLs (NOT encryption and NOT a hard security boundary). "
                    + "Because the file owner implicitly retains WRITE_DAC on NTFS (and FilzaLock keeps READ_CONTROL/WRITE_DAC for non-elevated restoration), "
                    + "the SAME Windows user can restore permissions with icacls/Set-Acl or Explorer's Security tab without the FilzaLock PIN. "
                    + "Administrators, SYSTEM, and offline disk access can also bypass it. Use Encrypted Vault (AES-256-GCM) for real confidentiality.";

    public static class AclSizeInformation extends Structure {
        public int aceCount;
        public int aclBytesInUse;
        public int aclBytesFree;

        @Override
        protected List<String> getFieldOrder() {
            return List.of("aceCount", "aclBytesInUse", "aclBytesFree");
        }
    }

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

        boolean ConvertStringSidToSidW(
                WString stringSid,
                PointerByReference sid
        );

        boolean EqualSid(Pointer pSid1, Pointer pSid2);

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

        boolean GetAclInformation(
                Pointer pAcl,
                AclSizeInformation pAclInformation,
                int nAclInformationLength,
                int dwAclInformationClass
        );

        boolean GetAce(
                Pointer pAcl,
                int dwAceIndex,
                PointerByReference pAce
        );

        boolean GetTokenInformation(
                WinNT.HANDLE tokenHandle,
                int tokenInformationClass,
                Pointer tokenInformation,
                int tokenInformationLength,
                IntByReference returnLength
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
        int attrs = Kernel32.INSTANCE.GetFileAttributes(toWin32Path(path));
        if (attrs == WinBase.INVALID_FILE_ATTRIBUTES) {
            return false;
        }
        return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }

    @Override
    public boolean hasMultipleHardLinks(Path path) {
        if (path == null || !isSupportedPlatform()) return false;
        return WindowsFileIdentityUtil.inspect(path)
                .map(WindowsFileIdentityUtil.FileIdentity::hasMultipleHardLinks)
                .orElse(false);
    }

    @Override
    public java.util.Optional<WindowsFileIdentityUtil.FileIdentity> inspectFileIdentity(Path path) {
        return WindowsFileIdentityUtil.inspect(path);
    }

    /**
     * Resolves the authoritative SID of the current running Windows process token.
     */
    @Override
    public String getCurrentUserSid() {
        if (!isSupportedPlatform()) {
            throw new WindowsProtectionException("Windows ACL operations require Windows.");
        }
        WinNT.HANDLEByReference tokenRef = new WinNT.HANDLEByReference();
        if (!Advapi32.INSTANCE.OpenProcessToken(
                Kernel32.INSTANCE.GetCurrentProcess(), WinNT.TOKEN_QUERY, tokenRef)) {
            int err = Kernel32.INSTANCE.GetLastError();
            throw new WindowsProtectionException("OpenProcessToken failed (Win32 error " + err + ").");
        }
        WinNT.HANDLE token = tokenRef.getValue();
        try {
            IntByReference needed = new IntByReference();
            Advapi32Ext.INSTANCE.GetTokenInformation(token, 1 /* TokenUser */,
                    null, 0, needed);
            int size = needed.getValue();
            if (size <= 0) {
                throw new WindowsProtectionException("GetTokenInformation(TokenUser) returned invalid buffer size.");
            }
            Memory buf = new Memory(size);
            if (!Advapi32Ext.INSTANCE.GetTokenInformation(token, 1 /* TokenUser */,
                    buf, size, needed)) {
                int err = Kernel32.INSTANCE.GetLastError();
                throw new WindowsProtectionException("GetTokenInformation(TokenUser) failed (Win32 error " + err + ").");
            }
            // TOKEN_USER begins with SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; }
            Pointer sidPtr = buf.getPointer(0);
            String sid = convertSidToString(sidPtr);
            if (sid.isBlank()) {
                throw new WindowsProtectionException("ConvertSidToStringSid failed for current process token.");
            }
            return sid;
        } finally {
            Kernel32.INSTANCE.CloseHandle(token);
        }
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
                new WString(toWin32Path(norm)),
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
            String fullSddl = sdToSddl(sd, infoFlags);

            WinDef.WORDByReference controlRef = new WinDef.WORDByReference();
            IntByReference revRef = new IntByReference();
            boolean inheritanceProtected = false;
            if (Advapi32Ext.INSTANCE.GetSecurityDescriptorControl(sd, controlRef, revRef)) {
                inheritanceProtected = (controlRef.getValue().intValue() & SE_DACL_PROTECTED) != 0;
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
        String lockSddl = String.format(
                "D:P(D;%s;%s;;;%s)(A;%s;%s;;;%s)(A;%s;FA;;;SY)",
                flags, DENY_DATA_MASK, userSid,
                flags, KEEP_CONTROL_MASK, userSid,
                flags
        );

        applyDaclFromSddl(norm, lockSddl, true);
        log.info("Applied restrictive NTFS ACL to {} for SID {}", norm, userSid);
    }

    @Override
    public void restoreSnapshot(Path path, AclSnapshot snapshot) {
        ensureSupported(path);
        if (snapshot == null || snapshot.sddl() == null || snapshot.sddl().isBlank()) {
            throw new WindowsProtectionException("No valid ACL snapshot available for restoration.");
        }
        Path norm = path.toAbsolutePath().normalize();
        if (isReparsePointOrSymlink(norm)) {
            throw new WindowsProtectionException("Refusing to restore NTFS ACL onto a symlink or reparse point: " + norm);
        }
        applyDaclFromSddl(norm, snapshot.sddl(), snapshot.inheritanceProtected());
        log.info("Restored original NTFS ACL for {}", norm);
    }

    @Override
    public boolean verifyLocked(Path path, boolean isDirectory, AclSnapshot snapshot) {
        return verifyLockedDetailed(path, isDirectory, snapshot).locked();
    }

    /**
     * Independently reads back the live binary security descriptor and validates:
     * 1. SE_DACL_PROTECTED control flag is set.
     * 2. Binary PACL contains ACCESS_DENIED_ACE_TYPE entry matching the target SID (via EqualSid).
     * 3. Cumulative denied access mask covers every required bit in DENY_DATA_MASK_INT.
     * 4. For directories, deny ACE includes both OBJECT_INHERIT_ACE and CONTAINER_INHERIT_ACE.
     */
    @Override
    public AclVerificationResult verifyLockedDetailed(Path path, boolean isDirectory, AclSnapshot snapshot) {
        if (!isSupportedPlatform()) {
            return new AclVerificationResult(false, false, 0, DENY_DATA_MASK_INT, false, "", "Non-Windows platform.");
        }
        Path norm = path.toAbsolutePath().normalize();
        if (!Files.exists(norm, LinkOption.NOFOLLOW_LINKS)) {
            return new AclVerificationResult(false, false, 0, DENY_DATA_MASK_INT, false, "", "Target path does not exist.");
        }

        String targetSidStr = (snapshot != null && snapshot.userSid() != null && !snapshot.userSid().isBlank())
                ? snapshot.userSid()
                : getCurrentUserSid();

        PointerByReference targetSidRef = new PointerByReference();
        if (!Advapi32Ext.INSTANCE.ConvertStringSidToSidW(new WString(targetSidStr), targetSidRef)) {
            int err = Kernel32.INSTANCE.GetLastError();
            return new AclVerificationResult(false, false, 0, DENY_DATA_MASK_INT, false, targetSidStr,
                    "ConvertStringSidToSidW failed (Win32 error " + err + ") for SID=" + targetSidStr);
        }

        Pointer targetSid = targetSidRef.getValue();
        PointerByReference daclRef = new PointerByReference();
        PointerByReference sdRef = new PointerByReference();

        try {
            int rc = Advapi32Ext.INSTANCE.GetNamedSecurityInfoW(
                    new WString(toWin32Path(norm)),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    null, null, daclRef, null, sdRef
            );
            if (rc != WinError.ERROR_SUCCESS) {
                return new AclVerificationResult(false, false, 0, DENY_DATA_MASK_INT, false, targetSidStr,
                        "GetNamedSecurityInfoW read-back failed (Win32 error " + rc + ").");
            }
            Pointer sd = sdRef.getValue();
            Pointer dacl = daclRef.getValue();
            try {
                WinDef.WORDByReference ctrlRef = new WinDef.WORDByReference();
                IntByReference revRef = new IntByReference();
                boolean protectedDacl = Advapi32Ext.INSTANCE.GetSecurityDescriptorControl(sd, ctrlRef, revRef)
                        && (ctrlRef.getValue().intValue() & SE_DACL_PROTECTED) != 0;

                if (dacl == null) {
                    return new AclVerificationResult(false, protectedDacl, 0, DENY_DATA_MASK_INT, false, targetSidStr,
                            "Live security descriptor has a NULL DACL (grants full access to everyone!).");
                }

                AclSizeInformation info = new AclSizeInformation();
                if (!Advapi32Ext.INSTANCE.GetAclInformation(dacl, info, info.size(), ACL_SIZE_INFORMATION_CLASS)) {
                    int err = Kernel32.INSTANCE.GetLastError();
                    return new AclVerificationResult(false, protectedDacl, 0, DENY_DATA_MASK_INT, false, targetSidStr,
                            "GetAclInformation failed (Win32 error " + err + ").");
                }

                int deniedMask = 0;
                int inheritedDenyFlags = 0;
                int allowCount = 0;
                int denyCount = 0;
                boolean sawAllowForTargetBeforeDeny = false;
                boolean sawDenyForTarget = false;
                boolean sawSystemFullControl = false;

                PointerByReference systemSidRef = new PointerByReference();
                boolean hasSystemSid = Advapi32Ext.INSTANCE.ConvertStringSidToSidW(
                        new WString("S-1-5-18"), systemSidRef);
                Pointer systemSid = hasSystemSid ? systemSidRef.getValue() : null;

                try {
                    for (int i = 0; i < info.aceCount; i++) {
                        PointerByReference aceRef = new PointerByReference();
                        if (!Advapi32Ext.INSTANCE.GetAce(dacl, i, aceRef)) {
                            continue;
                        }
                        Pointer ace = aceRef.getValue();
                        int aceType = ace.getByte(0) & 0xFF;
                        int aceFlags = ace.getByte(1) & 0xFF;
                        int aceSize = ace.getShort(2) & 0xFFFF;
                        // Standard ACCESS_ALLOWED/DENIED ACE header (4) + mask (4) + min SID (8) = 16 bytes
                        if (aceSize < 16) {
                            log.warn("Skipping malformed short ACE (size={}) at index {}", aceSize, i);
                            continue;
                        }
                        int mask = ace.getInt(4);
                        Pointer aceSid = ace.share(8);

                        if (aceType == ACCESS_DENIED_ACE_TYPE) {
                            denyCount++;
                            if (Advapi32Ext.INSTANCE.EqualSid(aceSid, targetSid)) {
                                sawDenyForTarget = true;
                                if ((aceFlags & INHERIT_ONLY_ACE) == 0) {
                                    deniedMask |= mask;
                                }
                                inheritedDenyFlags |= aceFlags;
                            }
                        } else if (aceType == ACCESS_ALLOWED_ACE_TYPE) {
                            allowCount++;
                            if (Advapi32Ext.INSTANCE.EqualSid(aceSid, targetSid) && !sawDenyForTarget) {
                                if ((mask & DENY_DATA_MASK_INT) != 0) {
                                    sawAllowForTargetBeforeDeny = true;
                                }
                            }
                            if (systemSid != null && Advapi32Ext.INSTANCE.EqualSid(aceSid, systemSid)
                                    && (mask & 0x001F01FF) == 0x001F01FF) {
                                sawSystemFullControl = true;
                            }
                        }
                    }
                } finally {
                    if (systemSid != null) {
                        Kernel32.INSTANCE.LocalFree(systemSid);
                    }
                }

                boolean maskComplete = (deniedMask & DENY_DATA_MASK_INT) == DENY_DATA_MASK_INT;
                boolean inheritanceValid = !isDirectory
                        || ((inheritedDenyFlags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE))
                        == (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE));
                boolean ok = protectedDacl && maskComplete && inheritanceValid
                        && !sawAllowForTargetBeforeDeny && sawSystemFullControl;

                String diag = String.format(
                        "sid=%s protected=%s aceCount=%d (deny=%d,allow=%d) deniedMask=0x%08X required=0x%08X inheritFlags=0x%02X inheritOk=%s allowBeforeDeny=%s systemFull=%s",
                        targetSidStr, protectedDacl, info.aceCount, denyCount, allowCount,
                        deniedMask, DENY_DATA_MASK_INT, inheritedDenyFlags, inheritanceValid,
                        sawAllowForTargetBeforeDeny, sawSystemFullControl
                );
                if (!ok) {
                    log.warn("Binary ACL verification FAILED for {}: {}", norm, diag);
                }
                return new AclVerificationResult(ok, protectedDacl, deniedMask, DENY_DATA_MASK_INT,
                        inheritanceValid, targetSidStr, diag);
            } finally {
                if (sd != null) Kernel32.INSTANCE.LocalFree(sd);
            }
        } catch (Exception e) {
            log.warn("verifyLockedDetailed threw exception for {}: {}", norm, e.getMessage());
            return new AclVerificationResult(false, false, 0, DENY_DATA_MASK_INT, false, targetSidStr,
                    "Exception during ACL verification: " + e.getMessage());
        } finally {
            Kernel32.INSTANCE.LocalFree(targetSid);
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
                    new WString(toWin32Path(path)),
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

    /**
     * Adds Win32 extended-length prefix (\\?\) for long local paths (>= 248 chars).
     */
    static String toWin32Path(Path path) {
        String s = path.toAbsolutePath().normalize().toString();
        if (s.length() >= 248 && !s.startsWith("\\\\?\\") && !s.startsWith("\\\\")) {
            return "\\\\?\\" + s;
        }
        return s;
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
