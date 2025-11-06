#include "cmd_options.h"
#include <gtest/gtest.h>

TEST(ProgramOptions, HelpOption) {
    CryptoGuard::ProgramOptions options;
    char *argv[] = {(char *)"program", (char *)"--help"};
    EXPECT_NO_THROW(options.Parse(2, argv));
}

TEST(ProgramOptions, ValidEncryptCommand) {
    CryptoGuard::ProgramOptions options;
    char *argv[] = {(char *)"program",  (char *)"--command", (char *)"encrypt",    (char *)"--input", (char *)"in.txt",
                    (char *)"--output", (char *)"out.txt",   (char *)"--password", (char *)"secret"};
    EXPECT_NO_THROW(options.Parse(9, argv));
    EXPECT_EQ(options.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::ENCRYPT);
    EXPECT_EQ(options.GetInputFile(), "in.txt");
    EXPECT_EQ(options.GetOutputFile(), "out.txt");
    EXPECT_EQ(options.GetPassword(), "secret");
}

TEST(ProgramOptions, ValidDecryptCommand) {
    CryptoGuard::ProgramOptions options;
    char *argv[] = {(char *)"program",  (char *)"--command", (char *)"decrypt",    (char *)"--input", (char *)"in.txt",
                    (char *)"--output", (char *)"out.txt",   (char *)"--password", (char *)"secret"};
    EXPECT_NO_THROW(options.Parse(9, argv));
    EXPECT_EQ(options.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::DECRYPT);
    EXPECT_EQ(options.GetInputFile(), "in.txt");
    EXPECT_EQ(options.GetOutputFile(), "out.txt");
    EXPECT_EQ(options.GetPassword(), "secret");
}

TEST(ProgramOptions, ValidChecksumCommand) {
    CryptoGuard::ProgramOptions options;
    char *argv[] = {(char *)"program", (char *)"--command", (char *)"checksum", (char *)"--input",
                    (char *)"in.txt",  (char *)"--output",  (char *)"out.txt"};
    EXPECT_NO_THROW(options.Parse(7, argv));
    EXPECT_EQ(options.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::CHECKSUM);
    EXPECT_EQ(options.GetInputFile(), "in.txt");
    EXPECT_EQ(options.GetOutputFile(), "out.txt");
    EXPECT_TRUE(options.GetPassword().empty());
}

TEST(ProgramOptions, MissingPasswordForEncrypt) {
    CryptoGuard::ProgramOptions options;
    char *argv[] = {(char *)"program", (char *)"--command", (char *)"encrypt", (char *)"--input",
                    (char *)"in.txt",  (char *)"--output",  (char *)"out.txt"};
    EXPECT_THROW(options.Parse(7, argv), std::exception);
}

TEST(ProgramOptions, MissingOutputForEncrypt) {
    CryptoGuard::ProgramOptions options;
    char *argv[] = {(char *)"program", (char *)"--command",  (char *)"encrypt", (char *)"--input",
                    (char *)"in.txt",  (char *)"--password", (char *)"secret"};
    EXPECT_THROW(options.Parse(7, argv), std::exception);
}

TEST(ProgramOptions, UnknownCommand) {
    CryptoGuard::ProgramOptions options;
    char *argv[] = {(char *)"program", (char *)"--command", (char *)"unknown", (char *)"--input", (char *)"in.txt"};
    EXPECT_THROW(options.Parse(5, argv), std::exception);
}

TEST(ProgramOptions, MissingInputFile) {
    CryptoGuard::ProgramOptions options;
    char *argv[] = {(char *)"program", (char *)"--command",  (char *)"encrypt", (char *)"--output",
                    (char *)"out.txt", (char *)"--password", (char *)"secret"};
    EXPECT_THROW(options.Parse(7, argv), std::exception);
}

TEST(ProgramOptions, EmptyInputFile) {
    CryptoGuard::ProgramOptions options;
    char *argv[] = {(char *)"program", (char *)"--command", (char *)"checksum", (char *)"--input", (char *)""};
    EXPECT_THROW(options.Parse(5, argv), std::exception);
}

TEST(ProgramOptions, ShortOptions) {
    CryptoGuard::ProgramOptions options;
    char *argv[] = {(char *)"program", (char *)"-c",      (char *)"encrypt", (char *)"-i",    (char *)"in.txt",
                    (char *)"-o",      (char *)"out.txt", (char *)"-p",      (char *)"secret"};
    EXPECT_NO_THROW(options.Parse(9, argv));
    EXPECT_EQ(options.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::ENCRYPT);
    EXPECT_EQ(options.GetInputFile(), "in.txt");
    EXPECT_EQ(options.GetOutputFile(), "out.txt");
    EXPECT_EQ(options.GetPassword(), "secret");
}

TEST(ProgramOptions, MixedLongAndShortOptions) {
    CryptoGuard::ProgramOptions options;
    char *argv[] = {(char *)"program", (char *)"-c",      (char *)"decrypt",    (char *)"--input", (char *)"in.txt",
                    (char *)"-o",      (char *)"out.txt", (char *)"--password", (char *)"secret"};
    EXPECT_NO_THROW(options.Parse(9, argv));
    EXPECT_EQ(options.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::DECRYPT);
    EXPECT_EQ(options.GetInputFile(), "in.txt");
    EXPECT_EQ(options.GetOutputFile(), "out.txt");
    EXPECT_EQ(options.GetPassword(), "secret");
}

TEST(ProgramOptions, EmptyPasswordForEncrypt) {
    CryptoGuard::ProgramOptions options;
    char *argv[] = {(char *)"program",  (char *)"--command", (char *)"encrypt",    (char *)"--input", (char *)"in.txt",
                    (char *)"--output", (char *)"out.txt",   (char *)"--password", (char *)""};
    EXPECT_THROW(options.Parse(9, argv), std::exception);
}

TEST(ProgramOptions, EmptyOutputForEncrypt) {
    CryptoGuard::ProgramOptions options;
    char *argv[] = {(char *)"program",  (char *)"--command", (char *)"encrypt",    (char *)"--input", (char *)"in.txt",
                    (char *)"--output", (char *)"",          (char *)"--password", (char *)"secret"};
    EXPECT_THROW(options.Parse(9, argv), std::exception);
}
