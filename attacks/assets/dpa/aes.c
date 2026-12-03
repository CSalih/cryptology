#include "libaes.h"

int main(void) {
    uint8_t state = 0;
    uint8_t round_keys = 0;

    aes128_encrypt(&state, &round_keys);


}