#include <optional>
#include <gtest/gtest.h>
#include "AES128.h"

extern "C" {
#include "aes.h"
}

#include <array>
#include <iomanip>
#include <iostream>

// Helper to print bytes for debugging
void PrintBytes (const std::string &label, const unsigned char *data, size_t len)
{
    std::cout << label << ": ";
    for (size_t i = 0; i < len; ++i)
    {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << (int) data[i]
                << " ";
    }
    std::cout << std::dec << std::endl;
}

class AESValidationTest : public ::testing::Test
{
protected:
    void SetUp () override {}

    // Helper to run both implementations and compare
    void VerifyEncryption (const std::array <unsigned char, 16> &key,
                           const std::array <unsigned char, 16> &input,
                           std::optional <std::array <unsigned char, 16>>
                           expected_output = std::nullopt)
    {
        // 1. Run User Implementation
        std::array <unsigned char, 16> user_output;
        AAES128::Encrypt(input, key, user_output);

        // 2. Run Tiny AES Implementation
        struct AES_ctx ctx;
        uint8_t tiny_buffer[16];
        std::copy(input.begin(), input.end(), tiny_buffer);

        AES_init_ctx(&ctx, key.data());
        AES_ECB_encrypt(&ctx, tiny_buffer);

        // 3. Compare User Output vs Tiny AES Output
        bool match_tiny = true;
        for (int i = 0; i < 16; ++i)
        {
            if (user_output[i] != tiny_buffer[i])
            {
                match_tiny = false;
                break;
            }
        }

        if (!match_tiny)
        {
            PrintBytes("Key", key.data(), 16);
            PrintBytes("Input", input.data(), 16);
            PrintBytes("User Output", user_output.data(), 16);
            PrintBytes("Tiny Output", tiny_buffer, 16);
        }
        ASSERT_TRUE(match_tiny) << "User implementation does not match Tiny AES-C";

        // 4. Compare vs Expected (if provided)
        if (expected_output.has_value())
        {
            const auto &expected = expected_output.value();
            bool match_expected = true;
            for (int i = 0; i < 16; ++i)
            {
                if (user_output[i] != expected[i])
                {
                    match_expected = false;
                    break;
                }
            }
            if (!match_expected)
            {
                PrintBytes("Expected Output", expected.data(), 16);
                PrintBytes("User Output        ", user_output.data(), 16);
            }
            ASSERT_TRUE(match_expected)
                    << "User implementation does not match expected vector";
        }
    }
};

// Test Case 1: FIPS-197 Appendix C.1
TEST_F(AESValidationTest, TC01_FIPS_197_C1)
{
    std::array <unsigned char, 16> key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f
    };
    std::array <unsigned char, 16> input = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0xcc, 0xdd, 0xee, 0xff
    };
    std::array <unsigned char, 16> expected = {
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b,
        0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80,
        0x70, 0xb4, 0xc5, 0x5a
    };

    VerifyEncryption(key, input, expected);
}

// Test Case 2: All Zeros
TEST_F(AESValidationTest, TC02_AllZeros)
{
    std::array <unsigned char, 16> key {};
    std::array <unsigned char, 16> input {};

    VerifyEncryption(key, input);
}

// Test Case 3: All Ones
TEST_F(AESValidationTest, TC03_AllOnes)
{
    std::array <unsigned char, 16> key {};
    std::array <unsigned char, 16> input {};

    key.fill(0xFF);
    input.fill(0xFF);

    VerifyEncryption(key, input);
}

// Test Case 4: Arbitrary/Random Pattern
TEST_F(AESValidationTest, TC04_ArbitraryPattern)
{
    std::array <unsigned char, 16> key = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae,
        0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88,
        0x09, 0xcf, 0x4f, 0x3c
    };
    std::array <unsigned char, 16> input = {
        0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a,
        0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2,
        0xe0, 0x37, 0x07, 0x34
    };

    VerifyEncryption(key, input);
}
