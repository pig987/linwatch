#include <fcntl.h>
#include <string>
#include <iostream>
#include <fstream>
#include <unistd.h>
#include <unordered_set>
#include <sys/fanotify.h>
#include <cctype>
#include "hash.hpp"

int main(int argc, char* argv[]){

    // 해시 목록 set에 올려놓기
    std::ifstream file("badhashes.txt");
    if (!file.is_open()){
        std::cerr <<  "Failed to open file\n";
        return 1;
    }
    std::string line;
    std::unordered_set<std::string> badhashes;
    while (std::getline(file, line)){
        if (line.empty()) continue;
        if (line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        for (char& c: line){
            c = std::tolower(c);
        }
        badhashes.insert(line);
    }

    // notification group 만들고 감시할 것 추가하기
    int group_fd = fanotify_init(FAN_CLASS_CONTENT, O_RDONLY);
    if (group_fd == -1){
        perror("fanotify_init");
        return 1;
    }
    if (fanotify_mark(group_fd, FAN_MARK_ADD, FAN_OPEN_EXEC_PERM | FAN_EVENT_ON_CHILD, AT_FDCWD, "/home/k/linwatch/test/") == -1){
        perror("fanotify_mark");
        return 1;
    }

    struct fanotify_event_metadata ev;
    struct fanotify_response res;
    // 이벤트 생기면 read
    while(true){
        std::cout << "Listening for events.\n";

        if (read(group_fd, &ev, sizeof(ev)) == -1){
            perror("read_event");
            return 1;
        }

        // 대상 파일 해시로 만들기
        std::string result = make_hash(ev.fd);
        res.fd = ev.fd;

        // 해시 목록과 대조하기
        if (result.empty()){
            std::cerr << "해시 계산 실패\n";
            res.response = FAN_DENY;
        }
        else if (badhashes.find(result) != badhashes.end()){
            std::cout << "악성 파일!! 실행하면 안돼!!\n";
            res.response = FAN_DENY;
        }
        else {
            std::cout << "악성 파일 아님\n";
            res.response = FAN_ALLOW;
        }
        
        if (write(group_fd, &res, sizeof(res)) == -1){
            perror("write");
            close(ev.fd);
            return 1;
        }
        close(ev.fd);
    }

    return 0;
}

