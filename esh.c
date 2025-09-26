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
#define DEFAULT_EXECUTION_RESULT { \
    false, \
    0 \
}

typedef char* Token_t;

Token_t* tokenize(char*);

void cleanup(char* raw_command){
    free(raw_command);
}

CommandExecutionResult_t* execute_command(char* raw_command, CommandExecutionResult_t* execution_result) {
    tokenize(raw_command);
    return execution_result;
}

u_int32_t count_tokens(char* command) {
    if (command == NULL) return 0;
    u_int32_t tokens = 0;

    for (u_int32_t i = 0; i < strlen(command); i++) {
        if (command[i] == ' ') tokens++;
    }

    return tokens;
}

Token_t* tokenize(char* command) {
    // returns tokens of the command (all words, separated by space)
    u_int32_t tokens_length = count_tokens(command) + 1;
    Token_t* tokens = (Token_t*)malloc(tokens_length * sizeof(Token_t));

    //printf("%s\n", command);
    Token_t token = strtok(command, " ");
    u_int32_t i = 0;

    while (token != NULL) {
        tokens[i++] = token;

        token = strtok(NULL, " ");
    }

    //printf("%s, %s, %s\n", tokens[0], tokens[1], tokens[2]);

    return tokens;
}

char* read_command_from_terminal() {
    char* raw_command = NULL;
    size_t command_length = 0;
    ssize_t bytes_read = getline(&raw_command, &command_length, stdin);

    return raw_command;
}

int main() {
    char* raw_command = NULL;
    CommandExecutionResult_t result = DEFAULT_EXECUTION_RESULT;

    while(1) {
        print_prompt();
        
        raw_command = read_command_from_terminal();

        execute_command(raw_command, &result);

        if (result.global_error) {
            print_execution_error();
            cleanup(raw_command);
            exit(1);
        }

        cleanup(raw_command);
    }

    return 0;
}
