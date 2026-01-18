#ifndef AES128_H
#define AES128_H

#include <array>

class AAES128
{
public:
    AAES128 () = default;
    ~AAES128 () = default;

    static void Encrypt (const std::array <unsigned char, 16> &Input, const std::array <unsigned char, 16> &Key,
                         std::array <unsigned char, 16> &Output);
    static void Decrypt (const std::array <unsigned char, 16> &Input, const std::array <unsigned char, 16> &Key,
                         std::array <unsigned char, 16> &Output);

private:
    static const std::array <unsigned char, 256> SBox_;
    static const std::array <unsigned char, 256> RSBox_;
    static const std::array <unsigned char, 11> RCon_;

private:
    static void KeyExpansion_ (const std::array <unsigned char, 16> &Key, std::array <unsigned char, 176> &ExpandedKey);
    static void AddRoundKey_ (std::array <std::array <unsigned char, 4>, 4> &State,
                              const std::array <unsigned char, 176> &ExpandedKey,
                              int Round);
    static void SubBytes_ (std::array <std::array <unsigned char, 4>, 4> &State);
    static void ShiftRows_ (std::array <std::array <unsigned char, 4>, 4> &State);
    static void MixColumns_ (std::array <std::array <unsigned char, 4>, 4> &State);

    static void InvSubBytes_ (std::array <std::array <unsigned char, 4>, 4> &State);
    static void InvShiftRows_ (std::array <std::array <unsigned char, 4>, 4> &State);
    static void InvMixColumns_ (std::array <std::array <unsigned char, 4>, 4> &State);

    static unsigned char GMul_ (unsigned char A, unsigned char B);
};

#endif // AES128_H
