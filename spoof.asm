.code

STACK_INFO STRUCT
	pRtlUserThreadStart			DQ 1
	dwRtlUserThreadStartSize	DQ 1

	pBaseThreadInitThunk		DQ 1
	dwBaseThreadInitThunkSize	DQ 1

	pGadgetAddress				DQ 1
	dwGadgetSize				DQ 1

	pTargetFunction				DQ 1
	pRbx						DQ 1
	dwNumberOfArguments			DQ 1
	pArgs						DQ 1
STACK_INFO ENDS


Spoof PROC
	
	; Extract return address to R11
	pop r11														; Top of the stack will have return address of the Function which has called this Spoof Function
																; When this Spoof function completes execution, we can use this value to resume the normal execution flow
	; Preserve the caller's nonvolatile registers
	push rbx
	push rbp
	push r13
	push r15

	mov r15, r11												; r15 now point to the original return address
	mov r13, rcx												; r13 now point to STACK_INFO struct												

	;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
	;			Creating Synthetic Frames
	;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

	push 0														; This will terminate the Stack Unwinding

	; Creating The First Thread Initialising Frame

	mov r10, [r13].STACK_INFO.dwRtlUserThreadStartSize			; Size of RtlUserThreadStart
	sub rsp, r10
	mov r10, [r13].STACK_INFO.pRtlUserThreadStart
	push r10													; Pusing the Return Address to RtlUserThreadStart

	; Creating The Second Thread Initialising Frame

	mov r10, [r13].STACK_INFO.dwBaseThreadInitThunkSize		; Size of BaseThreadInitThunk
	sub rsp, r10
	mov r10, [r13].STACK_INFO.pBaseThreadInitThunk
	push r10													; Pusing the Return Address to BaseThreadInitThunk

	; Creating the Gadget's Frame

	mov r10, [r13].STACK_INFO.dwGadgetSize						; Size of Gadget's Frame
	sub rsp, r10
	mov r10, [r13].STACK_INFO.pGadgetAddress	
	push r10													; Pushing the Return Address to Gadget's Address


	;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
	;			Configuring Arguments
	;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

	; Configuring first 4 arguments in the registers

	mov r10, [r13].STACK_INFO.pArgs
	mov rcx, [r10]
	mov rdx, [r10 + 8]
	mov r8,  [r10 + 16]
	mov r9,  [r10 + 24]

	mov rbp, 4

	; Looping to Configure Additional Arguments on the Stack
loop_start:
	cmp rbp, [r13].STACK_INFO.dwNumberOfArgs
	jae setup_rbx

	; Read args[rbp]
	mov r11, [r10 + rbp*8]

	; Write this argument into its stack slot
	mov [rsp + 8 + rbp*8], r11

	inc rbp
	jmp loop_start

	;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
	;			Setting Up RBX
	;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

	; Configure the Pointer to "restore" in rbx

setup_rbx:
	mov r10, restore
	mov [r13].STACK_INFO.pRbx, r10
	lea rbx, [r13].STACK_INFO.pRbx
	
	;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
	;			Executing the Target WinAPI
	;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

	; JMP to the Target Function

	mov r10, [r13].STACK_INFO.pTargetFunction
	jmp r10


	;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
	;			Restoring the Stack
	;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

	; Restoring the Stack to Original State (Before Spoof Function was called)

restore:
	add rsp, 24													; Reversing the effect of Pushing 3 return addresses

	mov r10, [r13].STACK_INFO.dwRtlUserThreadStartSize
	add rsp, r10

	mov r10, [r13].STACK_INFO.dwBaseThreadInitThunkSize
	add rsp, r10

	mov r10, [r13].STACK_INFO.dwGadgetSize
	add rsp, r10
	
	mov r11, r15

	; RSP now points to the previously saved non-volatile registries
	pop r15
	pop r13
	pop rbp
	pop rbx

	jmp r11

Spoof ENDP
end