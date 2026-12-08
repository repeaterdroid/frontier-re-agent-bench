
/work/target.o:     file format elf32-littlearm


Disassembly of section .text:

00000000 <fixed16_mat2x3_mul>:
   0:	cmp	r3, #0
   4:	bxle	lr
   8:	push	{r4, r5, r6, r7, r8, r9, sl, lr}
   c:	add	r2, r2, #4
  10:	ldr	r5, [r0]
  14:	ldr	r4, [r0, #4]
  18:	add	r6, r1, r3, lsl #3
  1c:	ldr	lr, [r0, #12]
  20:	ldr	ip, [r0, #16]
  24:	ldr	r7, [r0, #8]
  28:	ldr	r0, [r0, #20]
  2c:	ldr	r3, [r1, #4]
  30:	add	r1, r1, #8
  34:	ldr	r9, [r1, #-8]
  38:	cmp	r6, r1
  3c:	smull	r8, sl, r4, r3
  40:	smlal	r8, sl, r5, r9
  44:	lsr	r8, r8, #16
  48:	orr	r8, r8, sl, lsl #16
  4c:	smull	r3, sl, ip, r3
  50:	add	r8, r7, r8
  54:	str	r8, [r2, #-4]
  58:	mov	r8, sl
  5c:	smlal	r3, r8, lr, r9
  60:	lsr	r3, r3, #16
  64:	orr	r3, r3, r8, lsl #16
  68:	add	r3, r0, r3
  6c:	str	r3, [r2], #8
  70:	bne	2c <fixed16_mat2x3_mul+0x2c>
  74:	pop	{r4, r5, r6, r7, r8, r9, sl, pc}
