#include "prng.h"

/**
 * Estado interno do PRNG (Seed)
 * Deve ser inicializado via prng_seed() ou prng_set_seed().
 */
static UINT32 _seed = 123456789; /* Fallback inicial seguro para evitar zero */

/**
 * prng_seed - Inicializa a semente baseada no relógio do sistema e ciclos do processador
 */
void prng_seed(EFI_SYSTEM_TABLE *ST) {
    EFI_TIME t;
    UINT32 time_entropy = 0;

    /* 1. Tenta capturar a entropia do Relógio de Tempo Real (RTC) do UEFI */
    if (uefi_call_wrapper(ST->RuntimeServices->GetTime, 2, &t, NULL) == EFI_SUCCESS) {
        time_entropy = t.Nanosecond ^ t.Second ^ t.Minute ^ t.Hour ^ t.Day ^ t.Year;
    } else {
        time_entropy = 0xDEADBEEF;
    }
    
    /* 2. Captura entropia do TSC (Time Stamp Counter) de forma segura para x86_64 */
    UINT32 lo, hi;
    __asm__ __volatile__ ("rdtsc" : "=a" (lo), "=d" (hi));
    
    /* Combina as fontes de entropia */
    _seed = time_entropy ^ lo ^ hi;

    /* O algoritmo Xorshift NUNCA pode ter semente zero */
    if (_seed == 0) {
        _seed = 0x1337BEEF;
    }
}

/**
 * prng_set_seed - Define uma semente manual (Útil para perfis persistentes)
 */
void prng_set_seed(UINT32 seed) {
    _seed = seed;
    if (_seed == 0) _seed = 0x1337BEEF;
}

/**
 * prng_next - Motor principal do algoritmo Xorshift32
 */
UINT32 prng_next(void) {
    UINT32 x = _seed;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    _seed = x;
    return x;
}

/**
 * prng_dword - Wrapper semântico para retornar 32-bits (usado pelo módulo PCI)
 */
UINT32 prng_dword(void) {
    return prng_next();
}

/**
 * prng_range - Retorna um número dentro de um intervalo fechado [min, max]
 */
UINT32 prng_range(UINT32 min, UINT32 max) {
    if (min >= max) return min;
    /* Uso de módulo simples para evitar dependências de libs externas no UEFI */
    return min + (prng_next() % (max - min + 1));
}

/**
 * prng_byte - Retorna 8 bits pseudo-aleatórios
 */
UINT8 prng_byte(void) {
    return (UINT8)(prng_next() & 0xFF);
}

/**
 * prng_fill - Preenche um buffer de memória com bytes aleatórios
 */
void prng_fill(UINT8 *buf, UINTN len) {
    if (!buf) return; /* Prevenção contra Null Pointer Dereference */
    for (UINTN i = 0; i < len; i++) {
        buf[i] = prng_byte();
    }
}