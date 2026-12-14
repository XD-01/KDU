/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2020 - 2026
*
*  TITLE:       MAIN.CPP
*
*  VERSION:     2.00
*
*  DATE:        05 Dec 2026
*
*  Minimal stdin driver loader.
*
*  Reads a PE image from STD_INPUT_HANDLE, lays it out in user memory without
*  touching the filesystem or the loader, then maps it with the selected KDU
*  provider. No command line, no banner, no output unless HWIDLOAD_VERBOSE=1.
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/

#include "global.h"

BOOL g_UseLA57 = FALSE;

//
// Provider context and cleanup serialization. The console control handler and
// the top level exception filter use them so that a terminated process still
// unloads the provider and the victim driver it loaded.
//
static CRITICAL_SECTION g_CleanupLock;
static BOOL g_CleanupLockReady = FALSE;
static PKDU_CONTEXT g_pProvContext = NULL;
static WCHAR g_HwlDbPath[MAX_PATH * 2] = { 0 };

/*
* HwlReleaseProviderContext
*
* Purpose:
*
* Release the provider once, no matter which thread gets there first.
*
*/
static VOID HwlReleaseProviderContext()
{
    PKDU_CONTEXT Context = NULL;

    if (g_CleanupLockReady) {
        EnterCriticalSection(&g_CleanupLock);
        Context = g_pProvContext;
        g_pProvContext = NULL;
        LeaveCriticalSection(&g_CleanupLock);
    }
    else {
        Context = g_pProvContext;
        g_pProvContext = NULL;
    }

    if (Context)
        KDUProviderRelease(Context);
}

static BOOL WINAPI HwlConsoleCtrlHandler(
    DWORD CtrlType)
{
    UNREFERENCED_PARAMETER(CtrlType);

    HwlReleaseProviderContext();

    return FALSE;
}

static LONG WINAPI HwlTopLevelExceptionFilter(
    struct _EXCEPTION_POINTERS* ExceptionInfo)
{
    UNREFERENCED_PARAMETER(ExceptionInfo);

    HwlReleaseProviderContext();

    return EXCEPTION_EXECUTE_HANDLER;
}

/*
* HwlScrubEnvironment
*
* Purpose:
*
* Remove the control environment variables from the process environment block
* after they have been consumed, so they are neither readable nor inherited.
*
*/
static VOID HwlScrubEnvironment()
{
    SetEnvironmentVariableW(L"HWIDLOAD_PROVIDER", NULL);
    SetEnvironmentVariableW(L"HWIDLOAD_SC", NULL);
    SetEnvironmentVariableW(L"HWIDLOAD_DB", NULL);
    SetEnvironmentVariableW(L"HWIDLOAD_VERBOSE", NULL);
}

/*
* HwlDbPathIsRemovable
*
* Purpose:
*
* The database path is read from the environment and therefore untrusted.
* Only a copy staged inside %TEMP% is treated as disposable; a file that lives
* anywhere else belongs to the caller and must not be deleted.
*
*/
static BOOL HwlDbPathIsRemovable(
    _In_ LPCWSTR Path)
{
    WCHAR szTemp[MAX_PATH + 1];
    DWORD cchTemp;

    if (Path == NULL || Path[0] == 0)
        return FALSE;

    cchTemp = GetTempPathW(MAX_PATH, szTemp);
    if (cchTemp == 0 || cchTemp >= MAX_PATH)
        return FALSE;

    //
    // Case-insensitive prefix comparison without CRT helpers.
    //
    for (DWORD i = 0; i < cchTemp; i++) {

        WCHAR a = Path[i];
        WCHAR b = szTemp[i];

        if (a >= L'a' && a <= L'z') a -= (L'a' - L'A');
        if (b >= L'a' && b <= L'z') b -= (L'a' - L'A');

        if (a != b)
            return FALSE;
    }

    return TRUE;
}

#define HWIDLOAD_MAX_IMAGE_SIZE     (128 * 1024 * 1024)
#define HWIDLOAD_MAX_SECTIONS       96

/*
* HwlIsVerbose
*
* Purpose:
*
* Check whether diagnostic output is requested.
*
*/
static BOOL HwlIsVerbose()
{
    WCHAR szValue[8];

    if (GetEnvironmentVariableW(L"HWIDLOAD_VERBOSE", szValue, RTL_NUMBER_OF(szValue)) == 0)
        return FALSE;

    return (szValue[0] != L'0' && szValue[0] != 0);
}

/*
* HwlSilenceStdio
*
* Purpose:
*
* Redirect stdout/stderr to the null device. All provider and shellcode
* diagnostics keep working but leave no trace in the console or in a pipe.
*
*/
static VOID HwlSilenceStdio()
{
    HANDLE hNull;
    FILE* pFile = NULL;

    //
    // Redirect the CRT streams as well: SetStdHandle alone does not update the
    // already initialized stdout/stderr FILE objects.
    //
    freopen_s(&pFile, "NUL", "w", stdout);
    freopen_s(&pFile, "NUL", "w", stderr);

    hNull = CreateFileW(L"NUL",
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        0,
        NULL);

    if (hNull != INVALID_HANDLE_VALUE) {
        SetStdHandle(STD_OUTPUT_HANDLE, hNull);
        SetStdHandle(STD_ERROR_HANDLE, hNull);
    }
}

/*
* HwlEnvUlong
*
* Purpose:
*
* Read an unsigned integer environment variable.
*
*/
static ULONG HwlEnvUlong(
    _In_ LPCWSTR Name,
    _In_ ULONG DefaultValue)
{
    WCHAR szValue[32];
    LPWSTR pEnd = NULL;
    ULONG value;

    if (GetEnvironmentVariableW(Name, szValue, RTL_NUMBER_OF(szValue)) == 0)
        return DefaultValue;

    value = wcstoul(szValue, &pEnd, 0);
    if (pEnd == szValue)
        return DefaultValue;

    return value;
}

/*
* HwlRandomString
*
* Purpose:
*
* Fill buffer with a random hexadecimal string.
*
*/
static VOID HwlRandomString(
    _Out_writes_(cchBuffer) LPWSTR Buffer,
    _In_ SIZE_T cchBuffer,
    _In_ LPCWSTR Prefix)
{
    UCHAR randomBytes[8] = { 0 };
    WCHAR szRandom[17];
    ULONG i;

    if (cchBuffer == 0)
        return;

    Buffer[0] = 0;

    if (!supGenRandom(randomBytes, sizeof(randomBytes)))
        return;

    for (i = 0; i < sizeof(randomBytes); i++)
        swprintf_s(&szRandom[i * 2], 3, L"%02X", randomBytes[i]);
    szRandom[16] = 0;

    StringCchPrintfW(Buffer, cchBuffer, L"%ws%ws", Prefix, szRandom);
}

/*
* HwlReadStdin
*
* Purpose:
*
* Read the whole standard input stream into a heap buffer.
*
*/
static BOOL HwlReadStdin(
    _Out_ PBYTE* Data,
    _Out_ PULONG DataSize)
{
    HANDLE hInput;
    PBYTE buffer = NULL;
    SIZE_T capacity = 0, length = 0;
    DWORD bytesRead;
    BOOL bResult = FALSE;

    *Data = NULL;
    *DataSize = 0;

    hInput = GetStdHandle(STD_INPUT_HANDLE);
    if (hInput == NULL || hInput == INVALID_HANDLE_VALUE)
        return FALSE;

    do {

        if (length == capacity) {

            SIZE_T newCapacity;
            PBYTE newBuffer;

            newCapacity = (capacity == 0) ? 0x100000 : capacity * 2;
            if (newCapacity > HWIDLOAD_MAX_IMAGE_SIZE)
                newCapacity = HWIDLOAD_MAX_IMAGE_SIZE;

            if (newCapacity <= length) {
                //
                // Input reached the supported maximum; keep the bytes we have
                // instead of failing on the exact boundary.
                //
                bResult = (length != 0);
                break;
            }

            newBuffer = (PBYTE)supHeapAlloc(newCapacity);
            if (newBuffer == NULL)
                break;

            if (buffer) {
                RtlCopyMemory(newBuffer, buffer, length);
                RtlSecureZeroMemory(buffer, capacity);
                supHeapFree(buffer);
            }

            buffer = newBuffer;
            capacity = newCapacity;
        }

        if (!ReadFile(hInput, buffer + length, (DWORD)(capacity - length), &bytesRead, NULL)) {
            if (GetLastError() == ERROR_BROKEN_PIPE && length != 0)
                bResult = TRUE;
            break;
        }

        if (bytesRead == 0) {
            bResult = (length != 0);
            break;
        }

        length += bytesRead;

    } while (TRUE);

    if (!bResult) {
        if (buffer)
            supHeapFree(buffer);
        return FALSE;
    }

    *Data = buffer;
    *DataSize = (ULONG)length;
    return TRUE;
}

/*
* HwlMapImage
*
* Purpose:
*
* Build a section-aligned image in private memory. No loader, no file mapping,
* no disk I/O and no user-mode imports are resolved here: the kernel shellcode
* consumes the raw image and relocates/resolves it itself.
*
*/
static PVOID HwlMapImage(
    _In_reads_bytes_(DataSize) const PBYTE Data,
    _In_ ULONG DataSize,
    _Out_ PULONG MappedSize)
{
    PIMAGE_DOS_HEADER dosHeader;
    PIMAGE_NT_HEADERS ntHeaders;
    PIMAGE_SECTION_HEADER section;
    PBYTE imageBase;
    ULONG sizeOfImage, sizeOfHeaders, i;

    *MappedSize = 0;

    if (DataSize < sizeof(IMAGE_DOS_HEADER))
        return NULL;

    dosHeader = (PIMAGE_DOS_HEADER)Data;
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE)
        return NULL;

    if (dosHeader->e_lfanew <= 0 ||
        (ULONG)dosHeader->e_lfanew + sizeof(IMAGE_NT_HEADERS) > DataSize)
    {
        return NULL;
    }

    ntHeaders = (PIMAGE_NT_HEADERS)(Data + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE)
        return NULL;

    if (ntHeaders->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64)
        return NULL;

    if (ntHeaders->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return NULL;

    if (ntHeaders->FileHeader.NumberOfSections == 0 ||
        ntHeaders->FileHeader.NumberOfSections > HWIDLOAD_MAX_SECTIONS)
    {
        return NULL;
    }

    //
    // The whole section table has to fit the input buffer: it is read below
    // without any further bound check.
    //
    if ((ULONGLONG)dosHeader->e_lfanew + sizeof(IMAGE_NT_HEADERS) +
        (ULONGLONG)ntHeaders->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) >
        (ULONGLONG)DataSize)
    {
        return NULL;
    }

    sizeOfImage = ntHeaders->OptionalHeader.SizeOfImage;
    sizeOfHeaders = ntHeaders->OptionalHeader.SizeOfHeaders;

    if (sizeOfImage == 0 ||
        sizeOfImage > HWIDLOAD_MAX_IMAGE_SIZE ||
        sizeOfHeaders > sizeOfImage)
    {
        return NULL;
    }

    if (ntHeaders->OptionalHeader.AddressOfEntryPoint >= sizeOfImage)
        return NULL;

    imageBase = (PBYTE)VirtualAlloc(NULL,
        sizeOfImage,
        MEM_RESERVE | MEM_COMMIT,
        PAGE_READWRITE);

    if (imageBase == NULL)
        return NULL;

    RtlCopyMemory(imageBase, Data, min(sizeOfHeaders, DataSize));

    section = IMAGE_FIRST_SECTION(ntHeaders);
    for (i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++, section++) {

        ULONG virtualAddress = section->VirtualAddress;
        ULONG sizeOfRawData = section->SizeOfRawData;
        ULONG pointerToRawData = section->PointerToRawData;

        if (virtualAddress >= sizeOfImage)
            break;

        if (sizeOfRawData > sizeOfImage - virtualAddress)
            sizeOfRawData = sizeOfImage - virtualAddress;

        if (sizeOfRawData == 0)
            continue;

        if (pointerToRawData > DataSize ||
            sizeOfRawData > DataSize - pointerToRawData)
        {
            break;
        }

        RtlCopyMemory(imageBase + virtualAddress,
            Data + pointerToRawData,
            sizeOfRawData);
    }

    *MappedSize = sizeOfImage;
    return imageBase;
}

/*
* HwlFreeImage
*
* Purpose:
*
* Wipe the user-mode copy of the driver before releasing it.
*
*/
static VOID HwlFreeImage(
    _In_opt_ PVOID ImageBase,
    _In_ ULONG ImageSize)
{
    if (ImageBase == NULL)
        return;

    if (ImageSize != 0)
        RtlSecureZeroMemory(ImageBase, ImageSize);

    VirtualFree(ImageBase, 0, MEM_RELEASE);
}

/*
* HwlMapDriver
*
* Purpose:
*
* Read, map and execute the input driver.
*
*/
static INT HwlMapDriver()
{
    PBYTE imageData = NULL;
    ULONG imageDataSize = 0;
    ULONG imageSize = 0;
    PVOID imageBase;
    ULONG providerId, shellVersion, hvciEnabled, ntBuildNumber;
    PKDU_CONTEXT provContext;
    BOOL bMapped;

    if (!HwlReadStdin(&imageData, &imageDataSize))
        return 2;

    imageBase = HwlMapImage(imageData, imageDataSize, &imageSize);
    RtlSecureZeroMemory(imageData, imageDataSize);
    supHeapFree(imageData);

    if (imageBase == NULL)
        return 3;

    if (!ntsupUserIsFullAdmin()) {
        HwlFreeImage(imageBase, imageSize);
        return 4;
    }

    g_UseLA57 = supIsLA57Enabled();

    ntBuildNumber = 0;
    {
        OSVERSIONINFO osv;

        RtlSecureZeroMemory(&osv, sizeof(osv));
        osv.dwOSVersionInfoSize = sizeof(osv);
        if (NT_SUCCESS(RtlGetVersion((PRTL_OSVERSIONINFOW)&osv)))
            ntBuildNumber = osv.dwBuildNumber;
    }

    hvciEnabled = FALSE;
    {
        SYSTEM_CODEINTEGRITY_INFORMATION ciPolicy;
        ULONG dummy = 0;

        RtlSecureZeroMemory(&ciPolicy, sizeof(ciPolicy));
        ciPolicy.Length = sizeof(ciPolicy);

        if (NT_SUCCESS(NtQuerySystemInformation(
            SystemCodeIntegrityInformation,
            &ciPolicy,
            sizeof(ciPolicy),
            &dummy)))
        {
            hvciEnabled = (ciPolicy.CodeIntegrityOptions &
                CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED) != 0;
        }
    }

    //
    // Remember the external DB path before the environment is scrubbed; the
    // file is removed on exit.
    //
    {
        DWORD cchDbPath = GetEnvironmentVariableW(L"HWIDLOAD_DB",
            g_HwlDbPath,
            RTL_NUMBER_OF(g_HwlDbPath));

        if (cchDbPath == 0 || cchDbPath >= RTL_NUMBER_OF(g_HwlDbPath))
            g_HwlDbPath[0] = 0;
    }

    providerId = HwlEnvUlong(L"HWIDLOAD_PROVIDER", KDU_PROVIDER_DEFAULT);
    shellVersion = HwlEnvUlong(L"HWIDLOAD_SC", KDU_SHELLCODE_V1);

    if (shellVersion < KDU_SHELLCODE_V1 || shellVersion > KDU_SHELLCODE_V4)
        shellVersion = KDU_SHELLCODE_V1;

    provContext = KDUProviderCreate(providerId,
        hvciEnabled,
        ntBuildNumber,
        shellVersion,
        ActionTypeMapDriver);

    if (provContext == NULL) {
        HwlFreeImage(imageBase, imageSize);
        return 5;
    }

    //
    // Provider (and its driver DB) is loaded now, the environment variables are
    // no longer needed.
    //
    g_pProvContext = provContext;
    HwlScrubEnvironment();

    if (shellVersion == KDU_SHELLCODE_V3) {

        WCHAR szObjectName[40], szRegistryName[40];

        HwlRandomString(szObjectName, RTL_NUMBER_OF(szObjectName), L"Wf");
        HwlRandomString(szRegistryName, RTL_NUMBER_OF(szRegistryName), L"Ws");

        if (szObjectName[0]) {
            ScCreateFixedUnicodeString(&provContext->DriverObjectName, szObjectName);
            ScCreateFixedUnicodeString(&provContext->DriverRegistryPath, szRegistryName);
        }
    }

    bMapped = FALSE;

    //
    // Always release the provider and wipe the user-mode image, even if the
    // mapping path raises. A left-loaded provider driver is a much bigger
    // forensic artifact than a failed map.
    //
    __try {
        bMapped = provContext->Provider->Callbacks.MapDriver(provContext, imageBase);
    }
    __finally {
        HwlReleaseProviderContext();
        HwlFreeImage(imageBase, imageSize);
    }

    return bMapped ? 0 : 6;
}

/*
* HwlReleaseNtoskrnl
*
* Purpose:
*
* Unmap the user mode ntoskrnl.exe image that KDU loads to resolve kernel
* imports. It is only needed while the shellcode is being built; keeping it
* mapped leaves a kernel image in this process module list, which is a free
* flag for anything enumerating loaded modules.
*
*/
static VOID HwlReleaseNtoskrnl()
{
    HMODULE hNtos;
    NTSTATUS ntStatus;

    hNtos = GetModuleHandleW(L"ntoskrnl.exe");
    if (hNtos) {
        ntStatus = LdrUnloadDll(hNtos);
        if (!NT_SUCCESS(ntStatus)) {
            supPrintfEvent(kduEventWarning,
                "[~] Cannot unmap ntoskrnl.exe copy, NTSTATUS (0x%lX)\r\n", (ULONG)ntStatus);
        }
    }
}

/*
* main
*
* Purpose:
*
* Program entry point.
*
*/
int main(
    int argc,
    char** argv)
{
    INT retVal;

    UNREFERENCED_PARAMETER(argv);

    //
    // This build is a stdin-only loader. Any command line argument means the
    // caller expects the old KDU command set, which is not present here: fail
    // fast instead of blocking on stdin with the output silenced.
    //
    if (argc > 1)
        return 2;

    InitializeCriticalSection(&g_CleanupLock);
    g_CleanupLockReady = TRUE;

    SetConsoleCtrlHandler(HwlConsoleCtrlHandler, TRUE);
    SetUnhandledExceptionFilter(HwlTopLevelExceptionFilter);

    if (!HwlIsVerbose())
        HwlSilenceStdio();

    HeapSetInformation(NULL, HeapEnableTerminationOnCorruption, NULL, 0);

    __try {
        retVal = HwlMapDriver();
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        HwlReleaseProviderContext();
        retVal = -1;
    }

    KDUProviderUnloadDB();
    HwlReleaseNtoskrnl();

    if (HwlDbPathIsRemovable(g_HwlDbPath))
        supSecurelyDeleteFile(g_HwlDbPath);

    g_CleanupLockReady = FALSE;
    DeleteCriticalSection(&g_CleanupLock);

    return retVal;
}
