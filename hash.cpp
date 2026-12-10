#include "hash.hpp"
#include <vector>
#include <string>
#include <memory>
#include <iostream>
#include <openssl/evp.h>
#include <unistd.h>


std::string make_hash(int fd){
    // 빈 문자열은 에러 취급
    
    std::vector<unsigned char> buf(4096);

    //EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (ctx == nullptr){
        std::cerr << "EVP_MD_CTX_new failed\n";
        return "";
    }
    if ((EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr)) != 1){
        std::cerr << "EVP_DigestInit_ex failed\n";
        return "";
    }

    while(true){
        ssize_t n = read(fd, buf.data(), buf.size());
        if(n == -1){
            perror("read");
            return "";
        }
        if(n == 0) break;

        //읽어온 데이터를 해시ctx에 추가
        int ok = EVP_DigestUpdate(ctx.get(), buf.data(), n);
        if (ok != 1){
            std::cerr << "EVP_DigestUpdate failed\n";
            return "";
        }
    }

    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int len;
    if((EVP_DigestFinal_ex(ctx.get(), out, &len)) != 1){
        std::cerr << "EVP_DigestFinal_ex failed\n";
        return "";
    }

    // out(32바이트)을 64바이트 문자열로 만들기
    const char hex[] = "0123456789abcdef";
    std::string result64;
    for (unsigned int i = 0; i < len; i++){
        result64.push_back(hex[out[i] >> 4]);
        result64.push_back(hex[out[i] & 0x0f]);
    }

    return result64;
}