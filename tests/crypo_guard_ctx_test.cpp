#include "crypto_guard_ctx.h"
#include <gtest/gtest.h>
#include <sstream>

TEST(CryptoGuardTest, EncryptFileBasicFunctionality) {
    CryptoGuard::CryptoGuardCtx cryptoCtx;
    std::string testData = "Hello, World! This is test data.";
    std::string password = "test_password";

    std::stringstream inputStream(testData);
    std::stringstream encryptedStream;

    cryptoCtx.EncryptFile(inputStream, encryptedStream, password);

    EXPECT_FALSE(encryptedStream.str().empty());
    EXPECT_NE(testData, encryptedStream.str());
}

TEST(CryptoGuardTest, EncryptFileEmptyData) {
    CryptoGuard::CryptoGuardCtx cryptoCtx;
    std::string testData = "";
    std::string password = "password";

    std::stringstream inputStream(testData);
    std::stringstream encryptedStream;

    cryptoCtx.EncryptFile(inputStream, encryptedStream, password);

    EXPECT_FALSE(encryptedStream.str().empty());
}

TEST(CryptoGuardTest, EncryptFileLargeData) {
    CryptoGuard::CryptoGuardCtx cryptoCtx;
    std::string testData(5000, 'X');
    std::string password = "secure_password";

    std::stringstream inputStream(testData);
    std::stringstream encryptedStream;

    cryptoCtx.EncryptFile(inputStream, encryptedStream, password);

    EXPECT_FALSE(encryptedStream.str().empty());
    EXPECT_NE(testData, encryptedStream.str());
}

TEST(CryptoGuardTest, DecryptFile_BasicFunctionality) {
    CryptoGuard::CryptoGuardCtx cryptoCtx;
    std::string testData = "Test data for decryption";
    std::string password = "test_password";

    std::stringstream inputStream(testData);
    std::stringstream encryptedStream;
    std::stringstream decryptedStream;

    cryptoCtx.EncryptFile(inputStream, encryptedStream, password);
    encryptedStream.seekg(0);
    cryptoCtx.DecryptFile(encryptedStream, decryptedStream, password);

    EXPECT_EQ(testData, decryptedStream.str());
}

TEST(CryptoGuardTest, DecryptFile_WrongPasswordThrows) {
    CryptoGuard::CryptoGuardCtx cryptoCtx;
    std::string testData = "Secret data";
    std::string password = "correct_password";
    std::string wrongPassword = "wrong_password";

    std::stringstream inputStream(testData);
    std::stringstream encryptedStream;
    std::stringstream decryptedStream;

    cryptoCtx.EncryptFile(inputStream, encryptedStream, password);
    encryptedStream.seekg(0);

    ASSERT_THROW(cryptoCtx.DecryptFile(encryptedStream, decryptedStream, wrongPassword), std::runtime_error);
}

TEST(CryptoGuardTest, DecryptFileRoundTripMultipleTimes) {
    CryptoGuard::CryptoGuardCtx cryptoCtx;
    std::string testData = "Data to encrypt and decrypt multiple times";
    std::string password = "password123";

    std::stringstream inputStream(testData);
    std::stringstream encryptedStream;
    std::stringstream decryptedStream;

    cryptoCtx.EncryptFile(inputStream, encryptedStream, password);
    encryptedStream.seekg(0);
    cryptoCtx.DecryptFile(encryptedStream, decryptedStream, password);

    EXPECT_EQ(testData, decryptedStream.str());

    std::stringstream inputStream2(testData);
    std::stringstream encryptedStream2;
    std::stringstream decryptedStream2;

    cryptoCtx.EncryptFile(inputStream2, encryptedStream2, password);
    encryptedStream2.seekg(0);
    cryptoCtx.DecryptFile(encryptedStream2, decryptedStream2, password);

    EXPECT_EQ(testData, decryptedStream2.str());
}

TEST(CryptoGuardTest, CalculateChecksumBasicFunctionality) {
    CryptoGuard::CryptoGuardCtx cryptoCtx;
    std::string testData = "Data for checksum calculation";

    std::stringstream inputStream(testData);

    std::string checksum = cryptoCtx.CalculateChecksum(inputStream);

    EXPECT_FALSE(checksum.empty());
}

TEST(CryptoGuardTest, CalculateChecksumEmptyData) {
    CryptoGuard::CryptoGuardCtx cryptoCtx;
    std::string testData = "";

    std::stringstream inputStream(testData);

    std::string checksum = cryptoCtx.CalculateChecksum(inputStream);

    EXPECT_FALSE(checksum.empty());
}

TEST(CryptoGuardTest, CalculateChecksumSameDataSameChecksum) {
    CryptoGuard::CryptoGuardCtx cryptoCtx;
    std::string testData = "Identical data for checksum";

    std::stringstream inputStream1(testData);
    std::stringstream inputStream2(testData);

    std::string checksum1 = cryptoCtx.CalculateChecksum(inputStream1);
    std::string checksum2 = cryptoCtx.CalculateChecksum(inputStream2);

    EXPECT_EQ(checksum1, checksum2);
}
