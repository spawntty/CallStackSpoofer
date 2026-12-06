#include <Windows.h>

#include "spoofer.h"

int main() {

	// Get pointer to User32.MessageBoxA
	HMODULE pUser32 = LoadLibraryA("User32");
	UINT64 pMessageBoxA = GetProcAddress(pUser32, "MessageBoxA");

	for (int i = 0; i < 5; i ++)
		// Call CallStackSpoof with MessageBoxA pointer. 4 is the count of argument passed to MessageBoxA
		CallStackSpoof(
			pMessageBoxA, 
			4, 
			(UINT64)NULL,
			(UINT64)"Text",
			(UINT64)"Caption",
			(UINT64)MB_YESNO
		);


	printf("Clean Exit\n");
}
