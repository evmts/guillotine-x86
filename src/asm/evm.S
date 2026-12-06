// guillotine-x86: the EVM interpreter in raw x86-64 assembly.
// Target ISA is x86-64-v3 (AVX2, BMI1, BMI2, MOVBE, LZCNT) plus ADX. No AVX-512.
    .intel_syntax noprefix
#include "defs.inc"
    .text
#include "vm.inc"
#include "arith.inc"
#include "keccak.inc"
#include "pre.inc"
    .section .note.GNU-stack,"",@progbits
