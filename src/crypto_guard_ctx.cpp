#include "crypto_guard_ctx.h"

namespace CryptoGuard {

namespace dtl {

struct CtxDeleter {
    void operator()(EVP_CIPHER_CTX *ctx) const { EVP_CIPHER_CTX_free(ctx); }
};

struct MdCtxDeleter {
    void operator()(EVP_MD_CTX *ctx) const { EVP_MD_CTX_free(ctx); }
};

}  // namespace dtl

class CryptoGuardCtx::Impl {
public:
    using EVP_CIPHER_CTX_uptr = std::unique_ptr<EVP_CIPHER_CTX, dtl::CtxDeleter>;
    using EVP_MD_CTX_uptr = std::unique_ptr<EVP_MD_CTX, dtl::MdCtxDeleter>;

    Impl() { OpenSSL_add_all_algorithms(); }
    ~Impl() { EVP_cleanup(); }

    void EncryptFile(std::istream &instream, std::ostream &outstream, std::string_view password) {
        CryptFile(instream, outstream, password, 1);
    }

    void DecryptFile(std::istream &instream, std::ostream &outstream, std::string_view password) {
        CryptFile(instream, outstream, password, 0);
    }

    std::string CalculateChecksum(std::istream &instream) {
        if (!instream.good())
            throw std::runtime_error("Input stream is not in good state");

        EVP_MD_CTX_uptr mdctx(EVP_MD_CTX_new());

        if (!mdctx)
            ThrowEvpException("Failed to create EVP_MD_CTX");

        const EVP_MD *md = EVP_sha256();

        if (!EVP_DigestInit_ex2(mdctx.get(), md, NULL))
            ThrowEvpException("Message digest initialization failed");

        constexpr std::size_t buf_size = 1024;
        std::vector<unsigned char> in_buf(buf_size);
        unsigned char md_value[EVP_MAX_MD_SIZE];
        unsigned int md_len;

        while (!instream.eof()) {
            instream.read(reinterpret_cast<char *>(in_buf.data()), in_buf.size());
            int read = static_cast<int>(instream.gcount());

            if (!EVP_DigestUpdate(mdctx.get(), in_buf.data(), read))
                ThrowEvpException("Message digest update failed");
        }

        if (!EVP_DigestFinal_ex(mdctx.get(), md_value, &md_len))
            ThrowEvpException("Message digest finalization failed");

        std::stringstream hex_stream;
        hex_stream << std::hex << std::setfill('0');

        for (unsigned int i = 0; i < md_len; i++)
            hex_stream << std::setw(2) << static_cast<unsigned int>(md_value[i]);

        return hex_stream.str();
    }

private:
    struct AesCipherParams {
        static const std::size_t KEY_SIZE = 32;        // AES-256 key size
        static const size_t IV_SIZE = 16;              // AES block size (IV length)
        const EVP_CIPHER *cipher = EVP_aes_256_cbc();  // Cipher algorithm

        int encrypt;                              // 1 for encryption, 0 for decryption
        std::array<unsigned char, KEY_SIZE> key;  // Encryption key
        std::array<unsigned char, IV_SIZE> iv;    // Initialization vector
    };

    AesCipherParams CreateChiperParamsFromPassword(std::string_view password) {
        AesCipherParams params;
        constexpr std::array<unsigned char, 8> salt = {'1', '2', '3', '4', '5', '6', '7', '8'};

        int result = EVP_BytesToKey(params.cipher, EVP_sha256(), salt.data(),
                                    reinterpret_cast<const unsigned char *>(password.data()), password.size(), 1,
                                    params.key.data(), params.iv.data());

        if (result == 0) {
            throw std::runtime_error{"Failed to create a key from password"};
        }

        return params;
    }

    void ThrowEvpException(const std::string &e_str) {
        throw std::runtime_error(e_str + ERR_error_string(ERR_get_error(), NULL));
    }

    void CryptFile(std::istream &instream, std::ostream &outstream, std::string_view password, int encrypt) {
        if (!instream.good())
            throw std::runtime_error("Input stream is not in good state");
        if (!outstream.good())
            throw std::runtime_error("Output stream is not in good state");

        auto params = CreateChiperParamsFromPassword(password);
        params.encrypt = encrypt;

        EVP_CIPHER_CTX_uptr ctx(EVP_CIPHER_CTX_new());

        if (!ctx)
            ThrowEvpException("Failed to create EVP_CIPHER_CTX");

        if (!EVP_CipherInit_ex(ctx.get(), params.cipher, nullptr, params.key.data(), params.iv.data(), params.encrypt))
            ThrowEvpException("Failed to init crypt context");

        constexpr std::size_t buf_size = 1024;
        std::vector<unsigned char> out_buf(buf_size + EVP_MAX_BLOCK_LENGTH);
        std::vector<unsigned char> in_buf(buf_size);

        int out_len = 0;

        while (!instream.eof()) {
            instream.read(reinterpret_cast<char *>(in_buf.data()), in_buf.size());
            int read = static_cast<int>(instream.gcount());

            if (!EVP_CipherUpdate(ctx.get(), out_buf.data(), &out_len, in_buf.data(), read))
                ThrowEvpException("Failed during EVP_CipherUpdate");

            outstream.write(reinterpret_cast<char *>(out_buf.data()), out_len);
        }

        if (!EVP_CipherFinal_ex(ctx.get(), out_buf.data(), &out_len))
            ThrowEvpException("Failed during EVP_CipherFinal_ex");

        outstream.write(reinterpret_cast<char *>(out_buf.data()), out_len);
    }
};

CryptoGuardCtx::CryptoGuardCtx() : impl_(std::make_unique<Impl>()) {}
CryptoGuardCtx::~CryptoGuardCtx() = default;
void CryptoGuardCtx::EncryptFile(std::istream &instream, std::ostream &outStream, std::string_view password) {
    impl_->EncryptFile(instream, outStream, password);
}
void CryptoGuardCtx::DecryptFile(std::istream &instream, std::ostream &outStream, std::string_view password) {
    impl_->DecryptFile(instream, outStream, password);
}
std::string CryptoGuardCtx::CalculateChecksum(std::istream &instream) { return impl_->CalculateChecksum(instream); }

}  // namespace CryptoGuard
