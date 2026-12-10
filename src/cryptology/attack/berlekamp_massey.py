def berlekamp_massey(bits):
    n = len(bits)

    C = [1] + [0] * n
    B = [1] + [0] * n

    L = 0
    shift = 1

    for N in range(n):
        # Compute discrepancy
        d = bits[N]

        for i in range(1, L + 1):
            d ^= C[i] & bits[N - i]

        if d == 1:
            old_C = C[:]

            # C(u) = C(u) + u^shift B(u)  //correcting the feedback polynomial
            for i in range(shift, n + 1):
                C[i] ^= B[i - shift]

            if 2 * L <= N:
                L = N + 1 - L
                B = old_C
                shift = 1
            else:
                shift += 1
        else:
            shift += 1

    return L, C[: L + 1]
