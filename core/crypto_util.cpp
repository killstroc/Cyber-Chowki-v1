#include "crypto_util.h"
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <stdexcept>
namespace cc {
static std::string hex(const unsigned char* d, size_t n){
    static const char* k="0123456789abcdef"; std::string s; s.reserve(n*2);
    for(size_t i=0;i<n;i++){ s+=k[d[i]>>4]; s+=k[d[i]&15]; } return s; }
std::string sha256Hex(const std::string& data){
    unsigned char md[32]; unsigned int len=0;
    if(!EVP_Digest(data.data(),data.size(),md,&len,EVP_sha256(),nullptr)) throw std::runtime_error("sha256");
    return hex(md,len); }
std::string hmacSha256Hex(const std::string& key,const std::string& data){
    unsigned char md[EVP_MAX_MD_SIZE]; unsigned int len=0;
    if(!HMAC(EVP_sha256(),key.data(),(int)key.size(),(const unsigned char*)data.data(),data.size(),md,&len)) throw std::runtime_error("hmac");
    return hex(md,len); }
bool constantTimeEq(const std::string& a,const std::string& b){
    if(a.size()!=b.size()) return false;
    return CRYPTO_memcmp(a.data(),b.data(),a.size())==0; }
std::string randomHex(size_t bytes){
    std::vector<unsigned char> b(bytes);
    if(RAND_bytes(b.data(),(int)bytes)!=1) throw std::runtime_error("rand");
    return hex(b.data(),bytes); }
}
