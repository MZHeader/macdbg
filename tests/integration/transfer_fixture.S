// Source bytes 0..63 and a separate zero-filled destination in this image.
.text
.p2align 2
.globl _main
_main:
    adrp x0, _values@PAGE
    add x0, x0, _values@PAGEOFF
    add x1, x0, #96
    mov x2, #16
    ldar x3, [x0]
    ldarb w3, [x0]
    ldarh w3, [x0]
    stlr x3, [x1]
    stlrb w3, [x1]
    stlrh w3, [x1]
    ld1.16b {v1}, [x0]
    ld2.8h {v1, v2}, [x0]
    ld1.4s {v1, v2, v3, v4}, [x0]
    ld1.b {v1}[5], [x0]
    ld3.h {v1, v2, v3}[2], [x0]
    ld4r.16b {v1, v2, v3, v4}, [x0]
    st1.16b {v1}, [x1]
    st3.s {v1, v2, v3}[1], [x1]
    st2.8h {v1, v2}, [x1]
    ld1.16b {v0}, [x0], x2
    ld1r.4s {v1}, [x0], #4
    st1.8b {v0}, [x1], #8
    bic x3, x3, x2
    cbz x2, Lnext
Lnext:
    mov w0, #0
    ret

.data
.p2align 4
_values:
    .quad 0x0706050403020100, 0x0f0e0d0c0b0a0908
    .quad 0x1716151413121110, 0x1f1e1d1c1b1a1918
    .quad 0x2726252423222120, 0x2f2e2d2c2b2a2928
    .quad 0x3736353433323130, 0x3f3e3d3c3b3a3938
    .space 96
