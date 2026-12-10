#include <fcntl.h>
#include <string>
#include <iostream>
#include <fstream>
#include <unistd.h>
#include <unordered_set>
#include "hash.hpp"

int main(int argc, char* argv[]){
    // ./linwatch a.txt로 실행하면 argc는 2, argv[0]은 ./linwatch, argv[1]은 a.txt
    if (argc < 2){
        std::cerr << "usage: ./linwatch <path>\n";
        return 1;
    }
    std::string path = argv[1];

    // 해시 목록 set에 올려놓기
    std::ifstream file("badhashes.txt");
    if (!file.is_open()){
        std::cerr <<  "Failed to open file\n";
        return 1;
    }
    std::string line;
    std::unordered_set<std::string> badhashes;
    while (std::getline(file, line)){
        if (line.empty() || line[0] == '#') continue;
        badhashes.insert(line);
    }

    // 대상 파일 해시로 만들기
    int fd = open(path.c_str(), O_RDONLY);
    if (fd == -1){
        perror("open");
        return 1;
    }

    std::string result = make_hash(fd);
    close(fd);
    
    // 해시 목록과 대조하기
    if (result.empty()){
        std::cerr << "해시 계산 실패\n";
    }
    else if (badhashes.find(result) != badhashes.end()){
        std::cout << "악성 파일!! 실행하면 안돼!!\n";
    }
    else {
        std::cout << "악성 파일 아님\n";
    }

    return 0;
}

