// ASI Loader Injector
// Use MSVC to compile: cl injector.cpp

#include "injector.hpp"
#define MODULE_TIMEOUT 15000 //in ms
//#define DEBUG_MODE

DWORD GetProcessIdByName(const std::string& procName){
	DWORD pid = 0;
	HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if(snap == INVALID_HANDLE_VALUE) return 0;
	
	// const wchar_t *procNameW = std::wstring(procName.begin(), procName.end()).c_str();
	
	PROCESSENTRY32 pe;
	pe.dwSize = sizeof(pe); //required by winapi as not initializing dwSize results in Process32First failure (https://learn.microsoft.com/en-us/windows/win32/api/tlhelp32/ns-tlhelp32-processentry32w)

	
	if(Process32First(snap, &pe)){ //enum all process and compares them
		do{
			// WCHAR* to char* conversion
			_bstr_t b(pe.szExeFile);
			const char* convertedName = b;
		
			#ifdef DEBUG_MODE
			std::cout << "exeName: " << convertedName << "\n";
			std::cout << "exeName normal: " << pe.szExeFile << "\n";
			#endif

			if(_stricmp(convertedName, procName.c_str()) == 0){
				pid = pe.th32ProcessID;
				break;
			}
		}while(Process32Next(snap, &pe));
	}
	CloseHandle(snap);
	return pid;
}

uintptr_t GetModuleBaseAddress(DWORD pid, const std::string& moduleName){
	uintptr_t base = 0;
	HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
	if(snap == INVALID_HANDLE_VALUE) return 0;

	// const wchar_t *moduleNameW = std::wstring(moduleName.begin(), moduleName.end()).c_str();
	MODULEENTRY32 me;
	me.dwSize = sizeof(me);

	
	if(Module32First(snap, &me)){
		do{
			_bstr_t b(me.szModule);
			const char* convertedName = b;
		
			#ifdef DEBUG_MODE
			std::cout << "exeName: " << convertedName << "\n";
			std::cout << "exeName normal: " << me.szModule << "\n";
			#endif

			if(_stricmp(convertedName, moduleName.c_str()) == 0 || _stricmp(convertedName, moduleName.c_str()) == 0){
				base = reinterpret_cast<uintptr_t>(me.modBaseAddr);
				break;
			}
		}while(Module32Next(snap, &me));
	}
	CloseHandle(snap);
	return base;
}

bool InjectDLL(DWORD pid, const std::string& dllPath){
	if(dllPath.empty()) return false;

	// fuck you give me all your permissions
	// HANDLE hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
	
	// Creates a handle to the remote process with rw permissions
	HANDLE hProc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, pid);
	
	if(!hProc){
		std::cerr << "[INJECTION] OpenProcess failed: " << getLastErrorAsString() << std::endl;
		return false;
	}

	size_t size = dllPath.size() + 1; //for null terminator
	LPVOID remoteMem = VirtualAllocEx(hProc, nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if(!remoteMem){
		std::cerr << "[INJECTION] VirtualAllocEx failed: " << getLastErrorAsString() << std::endl;
		CloseHandle(hProc);
		return false;
	}

	size_t bytesWritten = 0;
	if(!WriteProcessMemory(hProc, remoteMem, dllPath.c_str(), size, &bytesWritten)){ //change nullptr to SIZE_T in order to check how many bytes were written
		std::cerr << "[INJECTION] WriteProcessMemory failed: " << getLastErrorAsString() << std::endl;
		VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
		CloseHandle(hProc);
		return false;
	}
	std::cout << "[INJECTION] Number of bytes written: " << bytesWritten << std::endl;

	HMODULE hKernel32 = GetModuleHandleA("Kernel32");
	if(!hKernel32){
		std::cerr << "[INJECTION] GetModuleHandleA failed: " << getLastErrorAsString() << std::endl;
		VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
		CloseHandle(hProc);
		return false;
	}

	FARPROC loadLibAddr = GetProcAddress(hKernel32, "LoadLibraryA");
	if(!loadLibAddr){
		std::cerr << "[INJECTION] GetProcAddress LoadLibraryA failed" << std::endl;
		VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
		CloseHandle(hProc);
		return false;
	}

	HANDLE hThread = CreateRemoteThread(hProc, nullptr, 0,
		                                (LPTHREAD_START_ROUTINE)loadLibAddr,
										remoteMem, 0, nullptr);
	if(!hThread){
		std::cerr << "[INJECTION] CreateRemoteThread failed: " << getLastErrorAsString() << std::endl;
		VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
		CloseHandle(hProc);
		return false;
	}

	WaitForSingleObject(hThread, INFINITE);
	DWORD exitCode = 0;
	GetExitCodeThread(hThread, &exitCode);

	CloseHandle(hThread);
	VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
	CloseHandle(hProc);

	return exitCode != 0;
}

bool WriteBytesRemote(HANDLE hProc, uintptr_t address, const std::vector<uint8_t>& data){
	SIZE_T written = 0;
	DWORD oldProtect = 0;

	VirtualProtectEx(hProc, (LPVOID)address, data.size(), PAGE_EXECUTE_READWRITE, &oldProtect);
	bool ok = WriteProcessMemory(hProc, (LPVOID)address, data.data(), data.size(), &written) && written == data.size();
	std::cout << "[PATCH] Number of bytes written: " << written << std::endl;
	VirtualProtectEx(hProc, (LPVOID)address, data.size(), oldProtect, &oldProtect);
	return ok;
}

bool PatchRemoteAddress(DWORD pid, const std::string& moduleName, uintptr_t offset, const std::vector<uint8_t>& newBytes){
	//TODO: >really< check if bytes are being patched properly into the process
	HANDLE hProc = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
	if(!hProc){
		std::cerr << "[PATCH] OpenProcess failed: " << getLastErrorAsString() << std::endl;
		return false;
	}

	uintptr_t base = GetModuleBaseAddress(pid, moduleName);
	if(!base){
		std::cerr << "[PATCH] Module '" << moduleName << "' not found in process" << std::endl;
		CloseHandle(hProc);
		return false;
	}

	uintptr_t remoteAddr = base + offset;
	bool res = WriteBytesRemote(hProc, remoteAddr, newBytes);
	CloseHandle(hProc);
	return res;
}

bool WaitForModule(DWORD pid, const std::string& moduleName, int timeout){
	const int sleepStep = 200;
	int elapsed = 0;
	while(elapsed < timeout){
		if(GetModuleBaseAddress(pid, moduleName) != 0) return true;
		Sleep(sleepStep);
		elapsed += sleepStep;
	}
	return false;
}

std::vector<uint8_t> parseHexBytes(const std::string& s){
	//TODO: improve parsing of bytes
	std::vector<uint8_t> out;
	size_t pos = 0;
	while(pos < s.size()){
		size_t comma = s.find(',', pos);
		std::string tok = (comma == std::string::npos) ? s.substr(pos) : s.substr(pos, comma - pos);

		while(!tok.empty() && isspace((unsigned char)tok.front())) tok.erase(tok.begin());
		while(!tok.empty() && isspace((unsigned char)tok.back())) tok.pop_back();
		if(!tok.empty()){
			int val = std::stoi(tok, nullptr, 16);
			out.push_back(static_cast<uint8_t>(val & 0xFF));
		}
		if(comma == std::string::npos) break;
		pos = comma + 1;
	}
	return out;
}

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

int main(int argc, char *argv[]){
	if(IsWindowsXPOrGreater()){
		HANDLE stdHandle = GetStdHandle(STD_OUTPUT_HANDLE);

		std::cout << "Injector (MSVC) for ASI Loader / runtime patch" << std::endl;
		if(argc < 4){
			std::cout << "Usage: injector.exe <process.exe> <path_to_dll> <moduleName:offsetHex> [patchBytesHex,...]" << std::endl;
			std::cout << "Example:\n\tinjector mspaint.exe C:\\mods\\myasi.dll mspaint.exe:0x123456 90,90,90" << std::endl;
		}
		
		std::string procName = argv[1];
		std::string dllPath = argv[2];
		std::string modOffset = argv[3];
	
		size_t colon = modOffset.find(':');
		if(colon == std::string::npos){
			SetConsoleTextAttribute(stdHandle, 0x0C);
			std::cerr << "Formatting error: expected <moduleName:offset>" << std::endl;
			SetConsoleTextAttribute(stdHandle, 0x0F);
			return EXIT_FAILURE;
		}
		std::string moduleName = modOffset.substr(0, colon);
	
		std::string offsetStr = modOffset.substr(colon + 1);
		if (offsetStr.empty()){
			SetConsoleTextAttribute(stdHandle, 0x0C);
			std::cerr << "Formatting error: missing offset after ':'\n";
			SetConsoleTextAttribute(stdHandle, 0x0F);
			return EXIT_FAILURE;
		}
		uintptr_t offset = 0;
		try{
			offset = static_cast<uintptr_t>(std::stoull(offsetStr, nullptr, 0));
		}catch (const std::invalid_argument&){
			SetConsoleTextAttribute(stdHandle, 0x0C);
			std::cerr << "Invalid offset: not a number: '" << offsetStr << "'\n";
			SetConsoleTextAttribute(stdHandle, 0x0F);
			return EXIT_FAILURE;
		}catch (const std::out_of_range&){
			SetConsoleTextAttribute(stdHandle, 0x0C);
			std::cerr << "Invalid offset: out of range: '" << offsetStr << "'\n";
			SetConsoleTextAttribute(stdHandle, 0x0F);
			return EXIT_FAILURE;
		}

		std::vector<uint8_t> patchBytes;
		if(argc >= 5) patchBytes = parseHexBytes(argv[4]);
	
		DWORD pid = GetProcessIdByName(procName);
		if(!pid){
			SetConsoleTextAttribute(stdHandle, 0x0C);
			std::cerr << "Process '" << procName << "' not found. Open the process before or specify the correct name" << std::endl;
			SetConsoleTextAttribute(stdHandle, 0x0F);
			return EXIT_FAILURE;
		}
		std::cout << "PID: " << pid << std::endl;
	
		std::cout << "Injecting DLL: " << dllPath << "..." << std::endl;
		if(!InjectDLL(pid, dllPath)){
			SetConsoleTextAttribute(stdHandle, 0x0C);
			std::cerr << "Failure injecting DLL, trying to directly patch bytes..." << std::endl;
			SetConsoleTextAttribute(stdHandle, 0x0F);
		}else{
			SetConsoleTextAttribute(stdHandle, 0x0A);
			std::cout << "DLL injection successful" << std::endl;
			SetConsoleTextAttribute(stdHandle, 0x0F);
		}
	
		std::cout << "Waiting for module '" << moduleName << "' to be loaded..." << std::endl;
		if(!WaitForModule(pid, moduleName, MODULE_TIMEOUT)){
			SetConsoleTextAttribute(stdHandle, 0x0C);
			std::cerr << "Timeout" << std::endl;
			SetConsoleTextAttribute(stdHandle, 0x0F);
			return EXIT_FAILURE;
		}
		
		std::cout << "Module is loaded. Applying patch..." << std::endl;
		if(!patchBytes.empty()){
			if(PatchRemoteAddress(pid, moduleName, offset, patchBytes)){
				SetConsoleTextAttribute(stdHandle, 0x0A);
				std::cout << "Patch applied successfully at 0x" << std::hex << offset << std::endl;
				SetConsoleTextAttribute(stdHandle, 0x0F);
			}else{
				SetConsoleTextAttribute(stdHandle, 0x0C);
				std::cerr << "Failure applying patch" << std::endl;
				SetConsoleTextAttribute(stdHandle, 0x0F);
			}
		}else{
			SetConsoleTextAttribute(stdHandle, 0x0A);
			std::cout << "No patch bytes provided, DLL injection was successful" << std::endl;
			SetConsoleTextAttribute(stdHandle, 0x0F);
		}
		
		return EXIT_SUCCESS;
	}else{
		std::cout << "Method not supported by OS. Terminating..." << std::endl;
		return EXIT_FAILURE;
	}
}