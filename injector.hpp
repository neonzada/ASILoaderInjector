#pragma once
#include <windows.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include <iostream>
#include <cstdint>
#include <cstdlib>
#include <comdef.h> //const WCHAR* to const char* conversion
#include <versionhelpers.h> //checking windows version

/**
 * @brief Gets the process ID via the name of the desired active process.
 * 
 * Looks up the running processes using a toolhelp snapshot and returns the first
 * PID whose executable name matches `procName`.
 * 
 * @note This does not open the process, it simply enumerates processes and gets the desired PID.
 * 
 * @param procName The executable name of the process to find.
 * @return DWORD with the process ID, or 0 if no match.
 */
DWORD GetProcessIdByName(const std::string& procName);

/**
 * @brief Gets the base address of a loaded module inside a process.
 * 
 * Uses CreateToolhelp32Snapshot with TH32CS_SNAPMODULE[32] to enumerate modules for
 * the process specified by `pid` and returns the module base address for the module whose
 * name or path matches `moduleName`.
 * 
 * @note `moduleName` may be the same name as the main exe, or a DLL filename.
 * 
 * @param pid The process ID.
 * @param moduleName The name or path of the module to locate in the target process.
 * @return Base address of the module in the target process, or 0 on failure.
 */
uintptr_t GetModuleBaseAddress(DWORD pid, const std::string& moduleName);

/**
 * @brief Injects a DLL into a remote process via CreateRemoteThread(LoadLibraryA)
 * following these steps:
 * 
 * - Opens a handle to the remote process with the necessary permissions.
 * 
 * - Allocates memory using VirtualAllocEx in the remote process for the DLL path string.
 * 
 * - Writes the DLL path using WriteProcessMemory in the memory allocated.
 * 
 * - Resolves the address of LoadLibraryA in the local process;
 * 
 * - Creates a remote thread in the target process which calls LoadLibraryA(remoteMem);
 * 
 * - Waits for the thread to finish and gets the exit code.
 * 
 * - Frees the remote allocation and closes handles.
 * 
 * Important notes:
 * 
 * - The injector process does NOT automatically become responsible for the DLL after injection
 * beyond loading it.
 * 
 * - The injector and the target process must have the same bitness (32-bit/64-bit).
 * @param pid The PID of the target process.
 * @param dllPath Path to the DLL to load in the remote process.
 * @return Non-zero on success, zero if any error occurs.
 */
bool InjectDLL(DWORD pid, const std::string& dllPath);

/**
 * @brief Writes bytes into the address space of a remote process.
 * 
 * The function attempts to modify memory in a target process at the absolute address specified
 * by `address`, trying to temporarily change the page protection to PAGE_EXECUTE_READWRITE before
 * writing, then restore the previous protection.
 * 
 * @note The function expects `hProc` to be a valid handle to the target process with
 * PROCESS_VM_WRITE | PROCESS_VM_OPERATION permissions
 * 
 * @param hProc Handle to the target process.
 * @param address Absolute memory address in the target process to write to (remoteAddr = baseAddr + offset);
 * @param data Byte vector that will be written to the target address.
 * @return Non-zero on success, zero if any error occurs.
 */
bool WriteBytesRemote(HANDLE hProc, uintptr_t address, const std::vector<uint8_t>& data);

/**
 * @brief Wrapper function that patches a remote address computed from module base + offset with new bytes.
 * @note `offset` is an offset relative to the module base (not a raw pointer).
 * @param pid The process ID of the target process.
 * @param moduleName The module filename in the target process.
 * @param offset Offset (in bytes) from the module base where the patch should be applied.
 * @param newBytes Byte vector to write into the target process at moduleBase + offset.
 * @return Non-zero on success, zero if any error occurs.
 */
bool PatchRemoteAddress(DWORD pid, const std::string& moduleName, uintptr_t offset, const std::vector<uint8_t>& newBytes);

/**
 * @brief Waits until a module is present in the target process or a timeout elapses.
 * @param pid The process ID to inspect.
 * @param moduleName The module filename to wait for.
 * @param timeoutMs Maximum number of milliseconds to wait before timeout.
 * @return Non-zero on success, zero if any error occurs.
 */
bool WaitForModule(DWORD pid, const std::string& moduleName, int timeout);

/**
 * @brief Parses a string of comma-separated hex byte tokens into a vector<uint8_t>.
 *
 * Accepts input like "90,90,90" or "0x90, 0x90, 90" or "FF, ab, 01", trimming whitespace.
 *
 * @param s The input string containing hex byte tokens separated by commas.
 * @return Vector containing parsed bytes; empty vector if no valid tokens.
 */
std::vector<uint8_t> parseHexBytes(const std::string& s);

/**
 * @brief Returns a human-readable version of the GetLastError() function return.
 * @return String with the error message.
 */
std::string getLastErrorAsString(){
	DWORD err = GetLastError();
	if(!err){ return ""; }
	char* message = 0;

	size_t size = FormatMessageA(
		FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
		0, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), (char*)&message, 0, nullptr);
	
	std::string res(message, size);
	LocalFree(message);
	return res;
}