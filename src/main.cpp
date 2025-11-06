#include "cmd_options.h"
#include "crypto_guard_ctx.h"
#include <fstream>
#include <iostream>

int main(int argc, char *argv[]) {
    CryptoGuard::ProgramOptions parser;
    try {
        parser.Parse(argc, argv);
    } catch (...) {
        std::cerr << "There is something wrong with options..." << std::endl;
        return 1;
    }

    using COMMAND_TYPE = CryptoGuard::ProgramOptions::COMMAND_TYPE;
    if (parser.GetCommand() == COMMAND_TYPE::HELP)
        return 0;

    try {
        std::ifstream inputFile(parser.GetInputFile(), std::ios::binary);
        std::ofstream outputFile(parser.GetOutputFile(), std::ios::binary);

        if (!inputFile.is_open())
            throw std::runtime_error("Failed to open input file: " + parser.GetInputFile());

        if (!outputFile.is_open())
            throw std::runtime_error("Failed to open output file: " + parser.GetOutputFile());

        CryptoGuard::CryptoGuardCtx cryptoCtx;

        switch (parser.GetCommand()) {
        case COMMAND_TYPE::ENCRYPT: {
            cryptoCtx.EncryptFile(inputFile, outputFile, parser.GetPassword());
            std::cout << "File encrypted successfully: " << parser.GetOutputFile() << std::endl;
            break;
        }

        case COMMAND_TYPE::DECRYPT: {
            cryptoCtx.DecryptFile(inputFile, outputFile, parser.GetPassword());
            std::cout << "File decrypted successfully: " << parser.GetOutputFile() << std::endl;
            break;
        }

        case COMMAND_TYPE::CHECKSUM: {
            std::string checksum = cryptoCtx.CalculateChecksum(inputFile);
            outputFile << checksum;
            std::cout << "Checksum in file: " << parser.GetOutputFile() << std::endl;
            break;
        }

        default:
            throw std::runtime_error("Unsupported command");
        }

    } catch (const std::exception &e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}
