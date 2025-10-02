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
#include <regex.h>

#include <errno.h>
#include <stdbool.h>

#define VERSION "0.0.1"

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

#define DEFAULT_ENV_PATH "/bin"
#define DEFAULT_ENV_LANG "en_US.UTF-8"
#define DEFAULT_ENV_VERSION VERSION

#define EXIT_GRACEFULLY_FLAG_MASK 0xf0

#define EXIT_GRACEFULLY(state) ((state.flags & EXIT_GRACEFULLY_FLAG_MASK))
#define SET_EXIT_GRACEFULLY(state) (state.flags = (state.flags & EXIT_GRACEFULLY_FLAG_MASK))
struct {
    char* current_path;
    bool EXIT_GRACEFULLY;
} global_state = {
    NULL,
    NULL
};

typedef struct {
    bool global_error;
    int exit_code;
} CommandExecutionResult_t;
#define DEFAULT_EXECUTION_RESULT { \
    false, \
    0 \
}

typedef char* Token_t;

typedef void (*Handler_fn)(Token_t*, size_t);
typedef struct {
    const char* cmd;
    Handler_fn handler;
} Cmd_Handler_map_entry_t;
/*
  ▄▄▄▄▄▄   ▄▄▄   ▄▄   ▄▄▄▄▄▄   ▄▄▄▄▄▄▄▄   ▄▄▄▄▄▄      ▄▄     ▄▄         ▄▄▄▄▄▄   ▄▄▄▄▄▄▄▄     ▄▄     ▄▄▄▄▄▄▄▄   ▄▄▄▄▄▄     ▄▄▄▄    ▄▄▄   ▄▄    ▄▄▄▄   
  ▀▀██▀▀   ███   ██   ▀▀██▀▀   ▀▀▀██▀▀▀   ▀▀██▀▀     ████    ██         ▀▀██▀▀   ▀▀▀▀▀███    ████    ▀▀▀██▀▀▀   ▀▀██▀▀    ██▀▀██   ███   ██  ▄█▀▀▀▀█  
    ██     ██▀█  ██     ██        ██        ██       ████    ██           ██         ██▀     ████       ██        ██     ██    ██  ██▀█  ██  ██▄      
    ██     ██ ██ ██     ██        ██        ██      ██  ██   ██           ██       ▄██▀     ██  ██      ██        ██     ██    ██  ██ ██ ██   ▀████▄  
    ██     ██  █▄██     ██        ██        ██      ██████   ██           ██      ▄██       ██████      ██        ██     ██    ██  ██  █▄██       ▀██ 
  ▄▄██▄▄   ██   ███   ▄▄██▄▄      ██      ▄▄██▄▄   ▄██  ██▄  ██▄▄▄▄▄▄   ▄▄██▄▄   ███▄▄▄▄▄  ▄██  ██▄     ██      ▄▄██▄▄    ██▄▄██   ██   ███  █▄▄▄▄▄█▀ 
  ▀▀▀▀▀▀   ▀▀   ▀▀▀   ▀▀▀▀▀▀      ▀▀      ▀▀▀▀▀▀   ▀▀    ▀▀  ▀▀▀▀▀▀▀▀   ▀▀▀▀▀▀   ▀▀▀▀▀▀▀▀  ▀▀    ▀▀     ▀▀      ▀▀▀▀▀▀     ▀▀▀▀    ▀▀   ▀▀▀   ▀▀▀▀▀  

*/
Token_t* tokenize(char*, size_t*);
void cleanup(char* raw_command);
Handler_fn find_buildin_handler(Token_t cmd);
/* <<helpers

 ▄▄    ▄▄  ▄▄▄▄▄▄▄▄   ▄▄▄▄▄▄   ▄▄          ▄▄▄▄   
 ██    ██  ▀▀▀██▀▀▀   ▀▀██▀▀   ██        ▄█▀▀▀▀█  
 ██    ██     ██        ██     ██        ██▄      
 ██    ██     ██        ██     ██         ▀████▄  
 ██    ██     ██        ██     ██             ▀██ 
 ▀██▄▄██▀     ██      ▄▄██▄▄   ██▄▄▄▄▄▄  █▄▄▄▄▄█▀ 
   ▀▀▀▀       ▀▀      ▀▀▀▀▀▀   ▀▀▀▀▀▀▀▀   ▀▀▀▀▀  
*/ 
int check_regex(char* str, const char* pattern) {
    regex_t regex;
    int reti;

    reti = regcomp(&regex, pattern, REG_EXTENDED);

    if (reti) {
        print_execution_error();
        return reti;
    }

    reti = regexec(&regex, str, 0, NULL, 0);

    regfree(&regex);

    return reti;
}

void init_environment() {
    const char* wd = getenv("PWD");

    if (clearenv() != 0) {
        print_execution_error();
        exit(1);
    }

    setenv("PATH", DEFAULT_ENV_PATH, 0);
    setenv("HOME", wd, 0);
    setenv("PWD", wd, 0);
    setenv("OLDPWD", wd, 0);
    setenv("LANG", DEFAULT_ENV_LANG, 0);
    setenv("ESH_VERSION", DEFAULT_ENV_VERSION, 0);
}

void cleanup(char* raw_command){
    free(raw_command);
}

u_int32_t count_tokens(char* command) {
    if (command == NULL) return 0;
    u_int32_t tokens = 0;

    for (u_int32_t i = 0; i < strlen(command); i++) {
        if (command[i] == ' ') tokens++;
    }

    return tokens;
}

Token_t* tokenize(char* command, size_t* tokens_len) {
    // returns tokens of the command (all words, separated by space)
    u_int32_t tokens_length = count_tokens(command) + 1;
    Token_t* tokens = (Token_t*)malloc((tokens_length + 1) * sizeof(Token_t));

    Token_t token = strtok(command, " ");
    u_int32_t i = 0;

    while (token != NULL) {
        tokens[i] = token;
        //tokens[i] = (Token_t)malloc(strlen(token) * sizeof(char));
        //strcpy(tokens[i], token);

        token = strtok(NULL, " ");
        i++;
    }

    //printf("%s, %s, %s\n", tokens[0], tokens[1], tokens[2]);
    *tokens_len = tokens_length;
    tokens[tokens_length] = NULL;

    return tokens;
}

void clean_tokens(Token_t* tokens, size_t tokens_length) {
    for (size_t i = 0; i < tokens_length; i++) {
        free(tokens[i]);
    }
    free(tokens);
}

char* read_command_from_terminal() {
    char* raw_command = NULL;
    char* processed_raw_command = NULL;
    size_t command_length = 0;
    ssize_t bytes_read = getline(&raw_command, &command_length, stdin);
    processed_raw_command = (char*)malloc((bytes_read + 1) * sizeof(char));
    const char* pattern = "^(\\s*\\|+)|(\\|+\\s*\\|+)|(\\|+\\s*)$"; // multiple pipes in row or spaces between pipes

    //printf("%d", check_regex(raw_command, pattern));

    if (check_regex(raw_command, pattern) == 0) {
        print_invalid_syntax();
        return NULL;
    }

    char* src = raw_command;
    char* dest = processed_raw_command;

    for (; *src != '\0' && *src != '\n'; src++) {
        if (*src == ' ') {
            if (
                dest == processed_raw_command || 
                *(dest - 1) == ' ' || // spaces must not be consequent
                *(dest - 1) == '|' // space must not follow the pipe
            ) {
                continue;
            }
        } else 
        if (*src == '|') {
            if (
                dest == processed_raw_command || 
                *(dest - 1) == ' '
            ) {
                *(--dest) = *src; // replace previous character with current (pipe) and move to this prevoius character (pretend we haven't moved from it)
            }
        }
        // default case: just copy the character
        *dest = *src;
        dest++;
    }

    size_t processed_length = (size_t)(dest - processed_raw_command);
    //printf("%d\n", processed_length);

    if (processed_raw_command[processed_length - 1] == ' ') {
        --processed_length;
    }

    processed_raw_command[processed_length] = '\0';

    free(raw_command);

    //printf("Processed command: %s\n", processed_raw_command);
    //printf("%d\n", strlen(processed_raw_command));

    return processed_raw_command;
}

/*
 ▄▄▄▄▄▄    ▄▄    ▄▄   ▄▄▄▄▄▄   ▄▄        ▄▄▄▄▄      ▄▄▄▄▄▄   ▄▄▄   ▄▄    ▄▄▄▄   
 ██▀▀▀▀██  ██    ██   ▀▀██▀▀   ██        ██▀▀▀██    ▀▀██▀▀   ███   ██  ▄█▀▀▀▀█  
 ██    ██  ██    ██     ██     ██        ██    ██     ██     ██▀█  ██  ██▄      
 ███████   ██    ██     ██     ██        ██    ██     ██     ██ ██ ██   ▀████▄  
 ██    ██  ██    ██     ██     ██        ██    ██     ██     ██  █▄██       ▀██ 
 ██▄▄▄▄██  ▀██▄▄██▀   ▄▄██▄▄   ██▄▄▄▄▄▄  ██▄▄▄██    ▄▄██▄▄   ██   ███  █▄▄▄▄▄█▀ 
 ▀▀▀▀▀▀▀     ▀▀▀▀     ▀▀▀▀▀▀   ▀▀▀▀▀▀▀▀  ▀▀▀▀▀      ▀▀▀▀▀▀   ▀▀   ▀▀▀   ▀▀▀▀▀  
*/

bool is_buildin(char* cmd){
    return find_buildin_handler(cmd) != NULL;
}

void handle_buildin_cd(Token_t* tokens, size_t tokens_leng) {
    if (tokens_leng != 2) {
        print_invalid_syntax();
        return;
    }
    char* path = tokens[1];
    setenv("PWD", path, 1);

    if (chdir(path) == -1) {
        print_execution_error();
    }
}

void handle_buildin_env(Token_t* tokens,  size_t tokens_leng) {
    printf("Do env\n");
    for (char** env_var = __environ; *env_var != NULL; env_var++) {
        puts(*env_var);
    }
}

void handle_buildin_export(Token_t* tokens, size_t tokens_leng) {
    printf("Do export\n");
    if (tokens_leng < 2) {
        print_invalid_syntax();
        return;
    }

    char* name, *value = NULL;
    const char* pattern = "\\w+=[^=]+";

    for (u_int32_t i = 1; i < tokens_leng; i++) {
        if (check_regex(tokens[i], pattern) == 0) {
            name = strtok(tokens[i], "=");
            value = strtok(NULL, "=");

            setenv(name, value, 1);
        }
    }
}

void handle_buildin_exit(Token_t* tokens, size_t tokens_leng) {
    global_state.EXIT_GRACEFULLY = true;
}

Cmd_Handler_map_entry_t cmd_handler_map[] = {
    {"cd", handle_buildin_cd},
    {"export", handle_buildin_export},
    {"exit", handle_buildin_exit},
    {"env", handle_buildin_env}
};

const size_t cmd_handler_map_size = sizeof(cmd_handler_map) / sizeof(Cmd_Handler_map_entry_t);

Handler_fn find_buildin_handler(Token_t cmd){
    for (u_int32_t i = 0; i < cmd_handler_map_size; i++) {
        //printf("%s == %s", cmd, cmd_handler_map[i].cmd);
        if (strcmp(cmd, cmd_handler_map[i].cmd) == 0) {
            return cmd_handler_map[i].handler;
        }
    }

    return NULL;
}

/*
                                                                                          
 ▄▄▄▄▄▄▄▄  ▄▄▄  ▄▄▄  ▄▄▄▄▄▄▄▄     ▄▄▄▄   ▄▄    ▄▄  ▄▄▄▄▄▄▄▄    ▄▄▄▄    ▄▄▄▄▄▄      ▄▄▄▄   
 ██▀▀▀▀▀▀   ██▄▄██   ██▀▀▀▀▀▀   ██▀▀▀▀█  ██    ██  ▀▀▀██▀▀▀   ██▀▀██   ██▀▀▀▀██  ▄█▀▀▀▀█  
 ██          ████    ██        ██▀       ██    ██     ██     ██    ██  ██    ██  ██▄      
 ███████      ██     ███████   ██        ██    ██     ██     ██    ██  ███████    ▀████▄  
 ██          ████    ██        ██▄       ██    ██     ██     ██    ██  ██  ▀██▄       ▀██ 
 ██▄▄▄▄▄▄   ██  ██   ██▄▄▄▄▄▄   ██▄▄▄▄█  ▀██▄▄██▀     ██      ██▄▄██   ██    ██  █▄▄▄▄▄█▀ 
 ▀▀▀▀▀▀▀▀  ▀▀▀  ▀▀▀  ▀▀▀▀▀▀▀▀     ▀▀▀▀     ▀▀▀▀       ▀▀       ▀▀▀▀    ▀▀    ▀▀▀  ▀▀▀▀▀   
*/

void execute_buildin_command(Token_t* tokens, size_t tokens_length, CommandExecutionResult_t* execution_result) {
    Handler_fn handler = find_buildin_handler(tokens[0]);

    if (handler == NULL) {
        print_command_not_found();
    }

    handler(tokens, tokens_length);
}

void execute_custom_command(Token_t* tokens, size_t tokens_length, CommandExecutionResult_t* execution_result){
    pid_t pid;

    pid = fork();

    if (pid == -1) {
        print_execution_error();
    } else if (pid == 0) {
        execvp(tokens[0], tokens);

        if (errno == ENOENT){
            print_command_not_found();
        }
    } else {
        int status;

        if (waitpid(pid, &status, 0) == -1) {
            print_execution_error();
        } else if (WIFEXITED(status)) {
            int exit_code = WEXITSTATUS(status);

            if (exit_code != 0) {
                print_execution_error();
            }
        }
    }
}


// TODO: fix issue with unabling to execute commands one after another within a pipe
CommandExecutionResult_t* execute_single_command(char* command, CommandExecutionResult_t* execution_result) {
    //printf("Executing single %s\n", command);
    size_t tokens_length;
    //return execution_result;
    Token_t* tokens = tokenize(command, &tokens_length);

    
    
    if (is_buildin(tokens[0])) {
        execute_buildin_command(tokens, tokens_length, execution_result);
    } else {
        execute_custom_command(tokens, tokens_length, execution_result);
        // print_command_not_found();
    }
    //clean_tokens(tokens, tokens_length);
    free(tokens);
    //printf(tokens[0]);

    return execution_result;
}

u_int32_t count_entries(char* raw_command, char chr) {
    u_int32_t res = 0;
    for (char* c = raw_command; (*c) != '\0'; c++) if (*c == chr) res++;
    return res;
}

CommandExecutionResult_t* execute_commands_worflow(char* raw_command, CommandExecutionResult_t* execution_result){
    u_int32_t commands_num = count_entries(raw_command, '|') + 1;
    char** commands = (char**)malloc((commands_num + 1) * sizeof(char*));

    char* command = strtok(raw_command, "|");
    u_int32_t i = 0;

    while (command != NULL) {
        commands[i] = (char*)malloc(strlen(command) * sizeof(char));
        strcpy(commands[i], command);
        //puts(commands[i]);

        command = strtok(NULL, "|");
        //printf("Scanned command: %s\n", command);
        i++;
    }

    commands[commands_num] = NULL;
    for (i = 0; i < commands_num; i++) {
        //printf("Copied command: %s\n", commands[i]);
        execute_single_command(commands[i], execution_result);
        free(commands[i]);
        //puts("Execution complete");
        //printf("Raw after execution: %s\n", raw_command);
    }
    free(commands);
    // printf("Commands: %s, %s, %s\n", commands[0], commands[1], commands[2]);
    
    //exit(0);
    return execution_result;
}
/*                      
 ▄▄▄  ▄▄▄     ▄▄      ▄▄▄▄▄▄   ▄▄▄   ▄▄ 
 ███  ███    ████     ▀▀██▀▀   ███   ██ 
 ████████    ████       ██     ██▀█  ██ 
 ██ ██ ██   ██  ██      ██     ██ ██ ██ 
 ██ ▀▀ ██   ██████      ██     ██  █▄██ 
 ██    ██  ▄██  ██▄   ▄▄██▄▄   ██   ███ 
 ▀▀    ▀▀  ▀▀    ▀▀   ▀▀▀▀▀▀   ▀▀   ▀▀▀ 
*/
int main(int arg_n, char** arg_vc) {
    char* raw_command = NULL;
    CommandExecutionResult_t result = DEFAULT_EXECUTION_RESULT;

    init_environment();

    while(1) {
        print_prompt();
        
        raw_command = read_command_from_terminal();

        if (raw_command != NULL){
            //execute_single_command(raw_command, &result);
            execute_commands_worflow(raw_command, &result);
        }

        if (result.global_error) {
            print_execution_error();
            cleanup(raw_command);
            exit(1);
        } else if (global_state.EXIT_GRACEFULLY) {
            cleanup(raw_command);
            exit(0);
        }

        cleanup(raw_command);
    }

    return 0;
}
