#include <sys/types.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>

#include <stdbool.h>

//
// You should use the following functions to print information
// Do not modify these functions
//

void print_prompt() {
    printf("esh > ");
    fflush(stdout);
}

void print_invalid_syntax() {
    printf("Invalid Syntax\n");
    fflush(stdout);
}

void print_command_not_found() {
    printf("Command Not Found\n");
    fflush(stdout);
}

void print_execution_error() {
    printf("Execution Error\n");
    fflush(stdout);
}

void print_blocked_syscall(char* syscall_name, int count, ...) {
    va_list args;
    va_start(args, count);
    printf("Blocked Syscall: %s ", syscall_name);
    for (int i = 0; i < count; i++) {
        char* arg = va_arg(args, char*);
        printf("%s ", arg);
    }
    printf("\n");
    fflush(stdout);
}

// 
// You can add your own functions here
//

typedef struct {
    bool global_error;
    int exit_code;
} CommandExecutionResult_t;

CommandExecutionResult_t* execute_command(char* raw_command, CommandExecutionResult_t* execution_result) {
    return execution_result;
}

char* read_command_from_terminal() {
    return NULL;
}

int main() {
    char* raw_command = NULL;
    CommandExecutionResult_t* result = NULL;

    while(1) {
        print_prompt();
        
        raw_command = read_command_from_terminal();

        result = execute_command(raw_command, result);

        if (result == NULL || result->global_error) {
            perror("Internal error, something went horribly wrong!\n");
            fflush(stderr);
            exit(1);
        }
    }

    return 0;
}
