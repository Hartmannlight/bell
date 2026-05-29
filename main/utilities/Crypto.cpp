#include "Crypto.h"

#include <mbedtls/base64.h>    // for mbedtls_base64_encode, mbedtls_base64_...
#include <mbedtls/bignum.h>    // for mbedtls_mpi_free, mbedtls_mpi_init
#include "esp_random.h"        // for esp_fill_random (hardware TRNG, replaces mbedtls entropy)
#include <mbedtls/pkcs5.h>     // for mbedtls_pkcs5_pbkdf2_hmac
#include <cstdint>             // for uint8_t
#include <stdexcept>           // for runtime_error

extern "C" {
#include "aes.h"  // for AES_ECB_decrypt, AES_init_ctx, AES_ctx
}

static unsigned char DHGenerator[1] = {2};

CryptoMbedTLS::CryptoMbedTLS() {}

CryptoMbedTLS::~CryptoMbedTLS() {
  if (aesCtxInitialized) {
    mbedtls_aes_free(&aesCtx);
  }
}

std::vector<uint8_t> CryptoMbedTLS::base64Decode(const std::string& data) {
  // Calculate max decode length
  size_t requiredSize;

  mbedtls_base64_encode(nullptr, 0, &requiredSize, (unsigned char*)data.c_str(),
                        data.size());

  std::vector<uint8_t> output(requiredSize);
  size_t outputLen = 0;
  mbedtls_base64_decode(output.data(), requiredSize, &outputLen,
                        (unsigned char*)data.c_str(), data.size());

  return std::vector<uint8_t>(output.begin(), output.begin() + outputLen);
}

std::string CryptoMbedTLS::base64Encode(const std::vector<uint8_t>& data) {
  // Calculate max output length
  size_t requiredSize;
  mbedtls_base64_encode(nullptr, 0, &requiredSize, data.data(), data.size());

  std::vector<uint8_t> output(requiredSize);
  size_t outputLen = 0;

  mbedtls_base64_encode(output.data(), requiredSize, &outputLen, data.data(),
                        data.size());

  return std::string(output.begin(), output.begin() + outputLen);
}

// Sha1
void CryptoMbedTLS::sha1Init() {
  // hmac=0: plain hash context — mbedtls 4.0 PSA requires this for md_starts/update/finish
  mbedtls_md_init(&sha1Context);
  mbedtls_md_setup(&sha1Context, mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), 0);
  mbedtls_md_starts(&sha1Context);
}

void CryptoMbedTLS::sha1Update(const std::string& s) {
  sha1Update(std::vector<uint8_t>(s.begin(), s.end()));
}
void CryptoMbedTLS::sha1Update(const std::vector<uint8_t>& vec) {
  mbedtls_md_update(&sha1Context, vec.data(), vec.size());
}

std::vector<uint8_t> CryptoMbedTLS::sha1FinalBytes() {
  std::vector<uint8_t> digest(20);  // SHA1 digest size

  mbedtls_md_finish(&sha1Context, digest.data());
  mbedtls_md_free(&sha1Context);

  return digest;
}

std::string CryptoMbedTLS::sha1Final() {
  auto digest = sha1FinalBytes();
  return std::string(digest.begin(), digest.end());
}

// HMAC SHA1 — RFC 2104 using plain SHA1 calls (mbedtls 4.0 PSA md_hmac broken).
std::vector<uint8_t> CryptoMbedTLS::sha1HMAC(
    const std::vector<uint8_t>& inputKey, const std::vector<uint8_t>& message) {
  // RFC 2104: keys longer than block size (64) must be hashed first
  std::vector<uint8_t> key = inputKey;
  if (key.size() > 64) {
    sha1Init();
    sha1Update(key);
    key = sha1FinalBytes();  // now 20 bytes
  }

  uint8_t k_ipad[64] = {}, k_opad[64] = {};
  for (size_t i = 0; i < 64; i++) {
    uint8_t ki = (i < key.size()) ? key[i] : 0;
    k_ipad[i] = ki ^ 0x36;
    k_opad[i] = ki ^ 0x5c;
  }

  // inner = SHA1(k_ipad || message)
  sha1Init();
  sha1Update(std::vector<uint8_t>(k_ipad, k_ipad + 64));
  sha1Update(message);
  auto inner = sha1FinalBytes();

  // result = SHA1(k_opad || inner)
  sha1Init();
  sha1Update(std::vector<uint8_t>(k_opad, k_opad + 64));
  sha1Update(inner);
  return sha1FinalBytes();
}

// AES CTR
void CryptoMbedTLS::aesCTRXcrypt(const std::vector<uint8_t>& key,
                                 std::vector<uint8_t>& iv, uint8_t* buffer,
                                 size_t nbytes) {
  if (!aesCtxInitialized) {
    mbedtls_aes_init(&aesCtx);
    aesCtxInitialized = true;
  }
  // needed for internal cache
  size_t off = 0;
  unsigned char streamBlock[16] = {0};

  // set IV
  if (mbedtls_aes_setkey_enc(&aesCtx, key.data(), key.size() * 8) != 0) {
    throw std::runtime_error("Failed to set AES key");
  }
  // Perform decrypt
  if (mbedtls_aes_crypt_ctr(&aesCtx, nbytes, &off, iv.data(), streamBlock,
                            buffer, buffer) != 0) {
    throw std::runtime_error("Failed to decrypt");
  }
}

void CryptoMbedTLS::aesECBdecrypt(const std::vector<uint8_t>& key,
                                  std::vector<uint8_t>& data) {

  struct AES_ctx aesCtr;
  AES_init_ctx(&aesCtr, key.data());

  for (unsigned int x = 0; x < data.size() / 16; x++) {

    AES_ECB_decrypt(&aesCtr, data.data() + (x * 16));
  }
}

// PBKDF2-HMAC-SHA1 — manual implementation using our working sha1HMAC.
// mbedtls 4.0 PSA: mbedtls_pkcs5_pbkdf2_hmac_ext uses md(hmac=1) internally,
// which silently returns zeros (same root cause as sha1HMAC before our fix).
std::vector<uint8_t> CryptoMbedTLS::pbkdf2HmacSha1(
    const std::vector<uint8_t>& password, const std::vector<uint8_t>& salt,
    int iterations, int digestSize) {
  std::vector<uint8_t> digest(digestSize);
  int numBlocks = (digestSize + 19) / 20;

  for (int block = 1; block <= numBlocks; block++) {
    // U1 = HMAC-SHA1(password, salt || INT(block))
    std::vector<uint8_t> saltBlock = salt;
    saltBlock.push_back((block >> 24) & 0xFF);
    saltBlock.push_back((block >> 16) & 0xFF);
    saltBlock.push_back((block >> 8)  & 0xFF);
    saltBlock.push_back( block        & 0xFF);

    auto u = sha1HMAC(password, saltBlock);
    auto t = u;

    for (int i = 1; i < iterations; i++) {
      u = sha1HMAC(password, u);
      for (int j = 0; j < 20; j++) t[j] ^= u[j];
    }

    int offset  = (block - 1) * 20;
    int toCopy  = std::min(20, digestSize - offset);
    for (int j  = 0; j < toCopy; j++) digest[offset + j] = t[j];
  }

  return digest;
}

void CryptoMbedTLS::dhInit() {
  privateKey = generateVectorWithRandomData(DH_KEY_SIZE);

  // initialize big num
  mbedtls_mpi prime, generator, res, privKey;
  mbedtls_mpi_init(&prime);
  mbedtls_mpi_init(&generator);
  mbedtls_mpi_init(&privKey);
  mbedtls_mpi_init(&res);

  // Read bin into big num mpi
  mbedtls_mpi_read_binary(&prime, DHPrime, sizeof(DHPrime));
  mbedtls_mpi_read_binary(&generator, DHGenerator, sizeof(DHGenerator));
  mbedtls_mpi_read_binary(&privKey, privateKey.data(), DH_KEY_SIZE);

  // perform diffie hellman G^X mod P
  mbedtls_mpi_exp_mod(&res, &generator, &privKey, &prime, NULL);

  // Write generated public key to vector
  this->publicKey = std::vector<uint8_t>(DH_KEY_SIZE);
  mbedtls_mpi_write_binary(&res, publicKey.data(), DH_KEY_SIZE);

  // Release memory
  mbedtls_mpi_free(&prime);
  mbedtls_mpi_free(&generator);
  mbedtls_mpi_free(&privKey);
  mbedtls_mpi_free(&res);
}

std::vector<uint8_t> CryptoMbedTLS::dhCalculateShared(
    const std::vector<uint8_t>& remoteKey) {
  // initialize big num
  mbedtls_mpi prime, remKey, res, privKey;
  mbedtls_mpi_init(&prime);
  mbedtls_mpi_init(&remKey);
  mbedtls_mpi_init(&privKey);
  mbedtls_mpi_init(&res);

  // Read bin into big num mpi
  mbedtls_mpi_read_binary(&prime, DHPrime, sizeof(DHPrime));
  mbedtls_mpi_read_binary(&remKey, remoteKey.data(), remoteKey.size());
  mbedtls_mpi_read_binary(&privKey, privateKey.data(), DH_KEY_SIZE);

  // perform diffie hellman (G^Y)^X mod P (for shared secret)
  mbedtls_mpi_exp_mod(&res, &remKey, &privKey, &prime, NULL);

  auto sharedKey = std::vector<uint8_t>(DH_KEY_SIZE);
  mbedtls_mpi_write_binary(&res, sharedKey.data(), DH_KEY_SIZE);

  // Release memory
  mbedtls_mpi_free(&prime);
  mbedtls_mpi_free(&remKey);
  mbedtls_mpi_free(&privKey);
  mbedtls_mpi_free(&res);

  return sharedKey;
}

// Random stuff — use ESP hardware TRNG directly (mbedtls 4.0 removed entropy API)
std::vector<uint8_t> CryptoMbedTLS::generateVectorWithRandomData(
    size_t length) {
  std::vector<uint8_t> randomVector(length);
  esp_fill_random(randomVector.data(), length);
  return randomVector;
}
