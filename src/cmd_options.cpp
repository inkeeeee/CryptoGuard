#include "cmd_options.h"

namespace CryptoGuard {

ProgramOptions::ProgramOptions() : desc_("Allowed options") {
    auto options = desc_.add_options();
    options("help,h", "Show help message");
    options("command,c", po::value<std::string>()->required(), "Command: encrypt, decrypt or checksum");
    options("input,i", po::value<std::string>()->required(), "Input file path");
    options("output,o", po::value<std::string>()->required(), "Output file path (optional for checksum)");
    options("password,p", po::value<std::string>(), "Password for encryption/decryption");
}

ProgramOptions::~ProgramOptions() = default;

void ProgramOptions::Parse(int argc, char *argv[]) {
    try {
        po::variables_map vm;
        po::store(po::parse_command_line(argc, argv, desc_), vm);

        if (vm.count("help")) {
            std::cout << desc_ << std::endl;
            command_ = COMMAND_TYPE::HELP;
            return;
        }

        po::notify(vm);

        std::string cmd_str = vm["command"].as<std::string>();

        auto it = commandMapping_.find(cmd_str);
        if (it == commandMapping_.end())
            throw std::invalid_argument("Unknown command: " + cmd_str + ". Use --help");

        command_ = it->second;

        inputFile_ = vm["input"].as<std::string>();
        if (inputFile_.empty())
            throw std::invalid_argument("Input file name is empty");

        outputFile_ = vm["output"].as<std::string>();
        if (outputFile_.empty())
            throw std::invalid_argument("Output file name is empty");

        if (command_ == COMMAND_TYPE::ENCRYPT || command_ == COMMAND_TYPE::DECRYPT) {
            if (!vm.count("password"))
                throw std::invalid_argument("Password is required for encrypt/decrypt command");

            password_ = vm["password"].as<std::string>();
            if (password_.empty())
                throw std::invalid_argument("Empty password");
        }

    } catch (const std::exception &e) {
        std::cerr << e.what() << std::endl;
        std::cerr << desc_ << std::endl;
        throw;
    }
}

}  // namespace CryptoGuard
