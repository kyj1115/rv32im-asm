.equ LEDR, 0xFF200000
.equ SW, 0xFF200040
.globl _start
.text
_start: li sp, _stack_top
        li s0, SW
        li s1, LEDR
        la s2, count
main:   lw a0, 0(s0)
        call show
        lw t0, 0(s2)
        addi t0, t0, 1
        sw t0, 0(s2)
        j main
show:   sw a0, 0(s1)
        ret
.data
count:  .word 0