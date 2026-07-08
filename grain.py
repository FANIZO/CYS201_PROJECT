from utilis import hex_to_bits_lsb, bits_to_hex_lsb, xor_bits


class Grain128AEADv2:
    def __init__(self, key_hex, iv_hex):
        self.key_bits = hex_to_bits_lsb(key_hex)
        self.iv_bits = hex_to_bits_lsb(iv_hex)

        if len(self.key_bits) != 128:
            raise ValueError("Key must be 128 bits / 32 hex characters.")

        if len(self.iv_bits) != 96:
            raise ValueError("IV must be 96 bits / 24 hex characters.")

        self.initialize_registers()
        self.initialized = False

    # ------------------------------------------------------------
    # Load Key and IV
    # ------------------------------------------------------------

    def initialize_registers(self):
        """
        NFSR is loaded with 128-bit key.
        LFSR is loaded with 96-bit IV, followed by 31 ones and one zero.
        """
        self.nfsr = self.key_bits[:]
        self.lfsr = self.iv_bits[:] + [1] * 31 + [0]

    def get_loaded_state(self):
        return {
            "NFSR": bits_to_hex_lsb(self.nfsr),
            "LFSR": bits_to_hex_lsb(self.lfsr)
        }

    # ------------------------------------------------------------
    # Grain-128AEADv2 Boolean Functions
    # ------------------------------------------------------------

    def lfsr_feedback(self):
        """
        L(St) = s0 + s7 + s38 + s70 + s81 + s96
        """
        s = self.lfsr

        return (
            s[0] ^
            s[7] ^
            s[38] ^
            s[70] ^
            s[81] ^
            s[96]
        )

    def nfsr_feedback(self):
        """
        F(Bt), excluding the external s0 term.
        Official Grain-128AEADv2 NFSR feedback function.
        """
        b = self.nfsr

        return (
            b[0] ^
            b[26] ^
            b[56] ^
            b[91] ^
            b[96] ^

            (b[3] & b[67]) ^
            (b[11] & b[13]) ^
            (b[17] & b[18]) ^
            (b[27] & b[59]) ^
            (b[40] & b[48]) ^
            (b[61] & b[65]) ^
            (b[68] & b[84]) ^

            (b[22] & b[24] & b[25]) ^
            (b[70] & b[78] & b[82]) ^
            (b[88] & b[92] & b[93] & b[95])
        )

    def h(self):
        """
        h(x) = x0x1 + x2x3 + x4x5 + x6x7 + x0x4x8

        where:
        x0 = b12
        x1 = s8
        x2 = s13
        x3 = s20
        x4 = b95
        x5 = s42
        x6 = s60
        x7 = s79
        x8 = s94
        """
        b = self.nfsr
        s = self.lfsr

        return (
            (b[12] & s[8]) ^
            (s[13] & s[20]) ^
            (b[95] & s[42]) ^
            (s[60] & s[79]) ^
            (b[12] & b[95] & s[94])
        )

    def output(self):
        """
        y_t = h(x) + s93 + b2 + b15 + b36 + b45 + b64 + b73 + b89
        """
        b = self.nfsr
        s = self.lfsr

        return (
            self.h() ^
            s[93] ^
            b[2] ^
            b[15] ^
            b[36] ^
            b[45] ^
            b[64] ^
            b[73] ^
            b[89]
        )

    # ------------------------------------------------------------
    # Clock Function
    # ------------------------------------------------------------

    def clock(self, use_y=False, lfsr_extra=0, nfsr_extra=0):
        """
        Performs one clock of Grain-128AEADv2.

        use_y=True means y_t is fed back into both LFSR and NFSR.
        lfsr_extra is used for key reintroduction into LFSR.
        nfsr_extra is used for key reintroduction into NFSR.
        """
        y = self.output()

        l_feedback = self.lfsr_feedback()
        n_feedback = self.nfsr_feedback()
        s0 = self.lfsr[0]

        if use_y:
            l_feedback ^= y
            n_feedback ^= y

        l_feedback ^= lfsr_extra
        n_feedback ^= nfsr_extra

        self.lfsr.pop(0)
        self.lfsr.append(l_feedback)

        self.nfsr.pop(0)
        self.nfsr.append(s0 ^ n_feedback)

        return y

    # ------------------------------------------------------------
    # 512-Round Initialization
    # ------------------------------------------------------------

    def initialize(self):
        """
        Official Grain-128AEADv2 initialization:

        Rounds 0 - 319:
            s127 = L(S) + y
            b127 = s0 + F(B) + y

        Rounds 320 - 383:
            s127 = L(S) + y + k[t - 256]
            b127 = s0 + F(B) + y + k[t - 320]

        Rounds 384 - 511:
            s127 = L(S)
            b127 = s0 + F(B)
        """
        self.initialize_registers()

        for t in range(512):
            if 0 <= t <= 319:
                self.clock(use_y=True)

            elif 320 <= t <= 383:
                self.clock(
                    use_y=True,
                    lfsr_extra=self.key_bits[t - 256],
                    nfsr_extra=self.key_bits[t - 320]
                )

            else:
                self.clock(use_y=False)

        self.initialized = True

    def get_initialized_state(self):
        return {
            "NFSR": bits_to_hex_lsb(self.nfsr),
            "LFSR": bits_to_hex_lsb(self.lfsr)
        }

    # ------------------------------------------------------------
    # Keystream, Encryption, Decryption
    # ------------------------------------------------------------

    def keystream(self, length):
        """
        After initialization, encryption uses:
            z_i = y_512+2i

        Therefore, use the first output bit after initialization,
        skip the next bit, then repeat.
        """
        stream = []

        for _ in range(length):
            z = self.clock()
            self.clock()
            stream.append(z)

        return stream

    def encrypt(self, plaintext_hex):
        plaintext_bits = hex_to_bits_lsb(plaintext_hex)

        self.initialize()

        keystream_bits = self.keystream(len(plaintext_bits))
        ciphertext_bits = xor_bits(plaintext_bits, keystream_bits)

        return bits_to_hex_lsb(ciphertext_bits)

    def decrypt(self, ciphertext_hex):
        return self.encrypt(ciphertext_hex)