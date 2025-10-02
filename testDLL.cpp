// Test DLL: compile with MSVC 
// cl /LD /EHsc testDLL.cpp user32.lib /Fe:testDLL.dll

#include <windows.h>
#include <stdio.h>

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved){
	if(reason == DLL_PROCESS_ATTACH){
		MessageBoxA(nullptr, "DLL injected successfully", "test_inject_dll", MB_OK | MB_TOPMOST);
	}
	return TRUE;
}