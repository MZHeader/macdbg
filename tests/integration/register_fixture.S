// Known ARM64 state for the register, call and memory previews.
.text
.p2align 2
.globl _main
_main:
    stp x29, x30, [sp, #-64]!
    mov x29, sp
    // x0 is text, x1 points to x0, and x2 points to x1.
    adrp x0, _text_reg@PAGE
    add x0, x0, _text_reg@PAGEOFF
    str x0, [sp, #16]
    add x1, sp, #16
    str x1, [sp, #24]
    add x2, sp, #24
    adrp x3, _unicode_reg@PAGE
    add x3, x3, _unicode_reg@PAGEOFF
    // Include zero, two wide integers and a cycle in the displayed values.
    mov x4, #0
    mov x5, #0x7788
    movk x5, #0x5566, lsl #16
    movk x5, #0x3344, lsl #32
    movk x5, #0x1122, lsl #48
    mov x6, #-1
    str x5, [sp, #32]
    str x4, [sp, #40]
    add x7, sp, #32
    add x8, sp, #48
    str x8, [x8]
    str x4, [sp, #56]
    // w10 is -1 with nonzero high bits in x10.
    add x9, x7, #8
    mov w10, #-1
    movk x10, #0x1234, lsl #48
    fmov d0, #3.25
    fmov s1, #-1.5
    movi.16b v2, #0xa5
    cmp x5, x5
.globl _reg_unknown
_reg_unknown:
    bl _inspect_noop
.globl _reg_sxtw
_reg_sxtw:
    ldrb w13, [x9, w10, sxtw]
.globl _reg_scaled
_reg_scaled:
    ldr x13, [x9, w10, sxtw #3]
.globl _reg_pair
_reg_pair:
    ldpsw x12, x13, [x7]
.globl _reg_nopair
_reg_nopair:
    ldnp x12, x13, [x7]
.globl _reg_byte
_reg_byte:
    ldr b3, [x7]
.globl _reg_half
_reg_half:
    ldr h3, [x7]
.globl _reg_pointer
_reg_pointer:
    ldr x12, [x2]
    mov x14, #-128
    str x14, [sp, #56]
.globl _reg_signed
_reg_signed:
    ldrsb x12, [sp, #56]
    ldrsh w12, [sp, #56]
    ldpsw x12, x13, [sp, #56]
    ldrsw x12, Lsigned
    adr x12, Lsigned
    mov x1, x3
.globl _reg_named
_reg_named:
    bl _strcmp
    mov w0, #0
    ldp x29, x30, [sp], #64
    ret
.globl _inspect_noop
_inspect_noop:
    ret
.p2align 2
Lsigned:
    .long 0xffbbccdd
.data
.align 3
.globl _text_reg
_text_reg:
    .asciz "Register \"demo\" text"
    .space 64
.globl _unicode_reg
_unicode_reg:
    .asciz "Caf\303\251 H\303\251llo"
    .space 64
