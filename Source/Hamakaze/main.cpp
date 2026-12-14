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
                break;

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
        KDUProviderRelease(provContext);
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

    hNtos = GetModuleHandleW(L"ntoskrnl.exe");
    if (hNtos)
        LdrUnloadDll(hNtos);
}

/*
* main
*
* Purpose:
*
* Program entry point.
*
*/
int main()
{
    INT retVal;

    if (!HwlIsVerbose())
        HwlSilenceStdio();

    HeapSetInformation(NULL, HeapEnableTerminationOnCorruption, NULL, 0);

    __try {
        retVal = HwlMapDriver();
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        retVal = -1;
    }

    KDUProviderUnloadDB();
    HwlReleaseNtoskrnl();

    {
        WCHAR szDbPath[MAX_PATH * 2];
        DWORD cchDbPath;

        cchDbPath = GetEnvironmentVariableW(L"HWIDLOAD_DB",
            szDbPath,
            RTL_NUMBER_OF(szDbPath));

        if (cchDbPath > 0 && cchDbPath < RTL_NUMBER_OF(szDbPath))
            supSecurelyDeleteFile(szDbPath);
    }

    return retVal;
}
