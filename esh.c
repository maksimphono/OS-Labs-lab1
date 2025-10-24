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
#include <sys/user.h> // For struct user_regs_struct
#include <sys/syscall.h>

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

#define IS_SINGLE_COMMAND true
#define IS_NOT_SINGLE_COMMAND false

#define IS_CHILD(p_id) (p_id == 0)

#define IS_STDOUT_REDIRECTION(token) (token[0] == '>')
#define IS_NOT_STDOUT_REDIRECTION(token) (token[0] != '>')

//#define NUMBER_OF_SYSCALLS 12
typedef enum {NORMAL, SANDBOX} Mode;
typedef enum {SUCCESS, UNKNOWN_ERROR, BLOCKED_SYSCALL} Trace_result;

typedef enum {
    ___NONE_TYPE = 0, 
    INT_32_TYPE  = 1, 
    UINT_32_TYPE = 2, 
    INT_64_TYPE  = 3, 
    UINT_64_TYPE = 4, 
    STRING_TYPE     , 
    ADDRESS_TYPE    , 
    OTHER_TYPE
} Syscall_arg_type;

const u_int32_t SYSCALL_ARG_TYPES_LENGTH = 8;

typedef unsigned long long reg_t; // data type to store value, read from 64-bit registers

typedef char* Token_t;

typedef void (*Handler_fn)(Token_t*, u_int32_t);

struct {
    char* current_path;
    bool EXIT_GRACEFULLY;
    Mode mode;
} global_state = {
    NULL,
    NULL,
    NORMAL
};

// TODO: reduce usage of global state, manipulate logic with arguments

typedef struct {
    bool global_error;
    int exit_code;
} CommandExecutionResult_t;
#define DEFAULT_EXECUTION_RESULT { \
    false, \
    0 \
}

// Structure, that will hold rules for each syscall, each element is a syscall with list of corresponding forbidden agruments values
struct {
    char** read;
    char** write;
    char** open;
    char** mmap;
    char** pipe;
    char** sched_yield;
    char** dup;
    char** clone;
    char** fork;
    char** execve;
    char** mkdir;
    char** chmod;
} Syscall_rules;

const u_int32_t NUMBER_OF_SYSCALLS = sizeof(Syscall_rules) / sizeof(char**);

char*** get_rules_for_syscall_id(u_int32_t id){
    switch(id) {
    case 0:  return &Syscall_rules.read;
    case 1:  return &Syscall_rules.write;
    case 2:  return &Syscall_rules.open;
    case 9:  return &Syscall_rules.mmap; 
    case 22: return &Syscall_rules.pipe;
    case 24: return &Syscall_rules.sched_yield;
    case 32: return &Syscall_rules.dup;
    case 56: return &Syscall_rules.clone;
    case 57: return &Syscall_rules.fork;
    case 59: return &Syscall_rules.execve;
    case 83: return &Syscall_rules.mkdir;
    case 90: return &Syscall_rules.chmod;
    }
    return NULL;
}
const char* get_name_for_syscall_id(u_int32_t id){
    switch(id) {
    case 0:  return "read";
    case 1:  return "write";
    case 2:  return "open";
    case 9:  return "mmap"; 
    case 22: return "pipe";
    case 24: return "sched_yield";
    case 32: return "dup";
    case 56: return "clone";
    case 57: return "fork";
    case 59: return "execve";
    case 83: return "mkdir";
    case 90: return "chmod";
    }
    return NULL;
}

struct  {
    Syscall_arg_type read[6];
    Syscall_arg_type write[6];
    Syscall_arg_type open[6];
    Syscall_arg_type mmap[6];
    Syscall_arg_type pipe[6];
    Syscall_arg_type sched_yield[6];
    Syscall_arg_type dup[6];
    Syscall_arg_type clone[6];
    Syscall_arg_type fork[6];
    Syscall_arg_type execve[6];
    Syscall_arg_type mkdir[6];
    Syscall_arg_type chmod[6];
} Syscall_arg_types_LUT = \
{
    /* read         */ { INT_32_TYPE  , STRING_TYPE  , UINT_64_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE  }, 
    /* write        */ { INT_32_TYPE  , STRING_TYPE  , UINT_64_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE  },
    /* open         */ { STRING_TYPE  , INT_32_TYPE  , UINT_32_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE  },
    /* mmap         */ { ADDRESS_TYPE , UINT_64_TYPE , INT_32_TYPE  , INT_32_TYPE  , INT_32_TYPE  , INT_32_TYPE   },
    /* pipe         */ { ADDRESS_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE  },
    /* sched_yield  */ { ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE  },
    /* dup          */ { INT_32_TYPE  , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE  },
    /* clone        */ { ADDRESS_TYPE , ADDRESS_TYPE , INT_32_TYPE  , ADDRESS_TYPE , ___NONE_TYPE , ___NONE_TYPE  },
    /* fork         */ { ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE  },
    /* execve       */ { STRING_TYPE  , ADDRESS_TYPE , ADDRESS_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE  },
    /* mkdir        */ { STRING_TYPE  , UINT_32_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE  },
    /* chmod        */ { STRING_TYPE  , UINT_32_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE , ___NONE_TYPE  }
};

const Syscall_arg_type* get_syscall_argument_types(reg_t syscall_num) {
    switch(syscall_num) {
    case 0:  return Syscall_arg_types_LUT.read;
    case 1:  return Syscall_arg_types_LUT.write;
    case 2:  return Syscall_arg_types_LUT.open;
    case 9:  return Syscall_arg_types_LUT.mmap;
    case 22: return Syscall_arg_types_LUT.pipe;
    case 24: return Syscall_arg_types_LUT.sched_yield;
    case 32: return Syscall_arg_types_LUT.dup;
    case 56: return Syscall_arg_types_LUT.clone;
    case 57: return Syscall_arg_types_LUT.fork;
    case 59: return Syscall_arg_types_LUT.execve;
    case 83: return Syscall_arg_types_LUT.mkdir;
    case 90: return Syscall_arg_types_LUT.chmod;
    }
}

struct {
    Token_t* lines;
    u_int32_t lines_num;
    u_int32_t curent_index;
} Command_queue_context;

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
Token_t* tokenize(char*, u_int32_t*, char separator);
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

// Same as regular 'execvp', but ignores all stdout redirections
int execvp_ignore_redirect(Token_t command, Token_t* tokens, u_int32_t tokens_length){
    u_int32_t length = 0;
    Token_t* tokens_without_redirect = (Token_t*)malloc((tokens_length + 1) * sizeof(Token_t));
    int result = 0;

    for (u_int32_t i = 0; tokens[i] != NULL; i++) {
        if (IS_NOT_STDOUT_REDIRECTION(tokens[i])) {
            tokens_without_redirect[length++] = tokens[i];
        }
    }
    tokens_without_redirect[length] = NULL;

    result = execvp(tokens_without_redirect[0], tokens_without_redirect);
    free(tokens_without_redirect);

    return result;
}

// Waits for child process to finish execution, analyzes exit code
// and print corresponding error message if necessary
void wait_child_finish(int pid) {
    int status;
    if (waitpid(pid, &status, 0) == -1 && errno != ECHILD) {
        // perror("waitpid error");
        print_execution_error();
    }

    if (WIFEXITED(status)) {
        // 2. Extract the actual exit code (0-255)
        int exit_code = WEXITSTATUS(status);
        if (exit_code != 0) {
            // printf("  -> Child %d exited with Code: %d\n", pid, exit_code);
            switch (exit_code) {
            case 127:
                print_command_not_found();
                break;
            default:
                print_execution_error();
                break;
            }
        }
    }
    // NOTE: don't know if this check is really necessary 
    else if (WIFSIGNALED(status)) {
        // The process was terminated by a signal (e.g., kill, Ctrl+C)
        if (status == SIGKILL) { // command was terminated because of blocked syscall in the pipeline
            // printf("Child (PID %d) blocked syscall acknowledged.\n", pid);
            return;
        }
        // printf("Child (PID %d) terminated by signal %d.\n", pid, WTERMSIG(status));
        print_execution_error();
    }

    fflush(stdout);
}

// Finds all files (or devices) where stdout is redirected in the command, opens corresponding file descriptors and returns them in the array
int* find_stdout_redirect_targets(Token_t* tokens, u_int32_t tokens_length, u_int32_t* targets_num) {
    u_int32_t* ids = (u_int32_t*)malloc(tokens_length * sizeof(int));
    int* fds;
    u_int32_t ids_len = 0;

    for (u_int32_t i = 1; i < tokens_length; i++) { // assuming first token is the command
        if (IS_STDOUT_REDIRECTION(tokens[i])) {
            ids[ids_len++] = i;
        }
    }

    *targets_num = ids_len;

    fds = (int*)malloc(*targets_num * sizeof(int));

    for (u_int32_t i = 0; i < *targets_num; i++){
        Token_t current_target = tokens[ids[i]];
        fds[i] = open(current_target + 1, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    }

    free(ids);
    return fds;
}

// Writes message to current terminal session, 
// regardless of is process child or where it's stdout points to
void write_to_terminal(const char *message) {
    // 1. Open the controlling terminal device file.
    int tty_fd = open("/dev/tty", O_WRONLY);

    if (tty_fd == -1) {
                        // perror("Error opening /dev/tty. Falling back to stderr");
        // fprintf(stderr, "[Fallback Message]: %s\n", message);
        // fflush(stderr);
        return;
    }

        ssize_t len = strlen(message);
        ssize_t bytes_written = write(tty_fd, message, len);

    if (bytes_written == -1 || bytes_written < len) {
                // perror("Error writing to /dev/tty");
    }
    
        close(tty_fd);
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

    // Initialize syscalls rules (all empty initially):
    memset(&Syscall_rules, 0, NUMBER_OF_SYSCALLS * sizeof(char**));
}

void clean_syscall_rules(){
    int i = 0;
    for (char*** rule = (char***)&Syscall_rules; rule != &Syscall_rules + NUMBER_OF_SYSCALLS; rule++) {
        if (*rule != NULL) {
            for (i = 0; (*rule)[i] != NULL; i++) {
                free((*rule)[i]);
            }
            free(*rule);
        }
    }
}

void reset_syscall_rules(){
    clean_syscall_rules();
    memset(&Syscall_rules, 0, NUMBER_OF_SYSCALLS * sizeof(char**));
}

// Will set rules for the syscall by provided name
void set_rules_for_syscall_name(char* name, char** arguments, u_int32_t arguments_length) {
    u_int32_t ids[] = {0, 1, 2, 9, 22, 24, 32, 56, 57, 59, 83, 90};
    const char* names[] = {"read", "write", "open", "mmap", "pipe", "sched_yield", "dup", "clone", "fork", "execve", "mkdir", "chmod"};
    char*** rule = NULL;
    u_int32_t i;

    for (i = 0; i < NUMBER_OF_SYSCALLS; i++) {
        if (strcmp(names[i], name) == 0) {
            rule = get_rules_for_syscall_id(ids[i]);
            break;
        }
    }

    if (*rule == NULL){
        *rule = (char**)malloc((arguments_length + 1) * sizeof(char*));

        // copying arguments, if no arguments were specified -> just allocate memory to mark, that this syscall is forbidden
        for (i = 0; i < arguments_length; i++) {
            (*rule)[i] = (char*)malloc(sizeof(arguments[i]) * sizeof(char));
            strcpy((*rule)[i], arguments[i]);
        }

        (*rule)[arguments_length] = NULL;
    }
}

void cleanup(char* raw_command){
    global_state.mode = NORMAL;
    if (raw_command != NULL)
        free(raw_command);
}

bool check_command(char* raw_command) {
    const char* pattern = "^(\\s*\\|+)|(\\|+\\s*\\|+)|(\\|+\\s*>+)|(>+\\s*\\|+)|(<+)|(>{2,})|(\\|+\\s*)$"; // multiple pipes in row or spaces between pipes

    if (check_regex(raw_command, pattern) == 0) {
        //print_invalid_syntax();
        //free(raw_command);
        return false;
    }

    return true;
}
/*
 ▄▄▄▄▄▄▄▄    ▄▄▄▄    ▄▄   ▄▄▄  ▄▄▄▄▄▄▄▄  ▄▄▄   ▄▄    ▄▄▄▄   
 ▀▀▀██▀▀▀   ██▀▀██   ██  ██▀   ██▀▀▀▀▀▀  ███   ██  ▄█▀▀▀▀█  
    ██     ██    ██  ██▄██     ██        ██▀█  ██  ██▄      
    ██     ██    ██  █████     ███████   ██ ██ ██   ▀████▄  
    ██     ██    ██  ██  ██▄   ██        ██  █▄██       ▀██ 
    ██      ██▄▄██   ██   ██▄  ██▄▄▄▄▄▄  ██   ███  █▄▄▄▄▄█▀ 
    ▀▀       ▀▀▀▀    ▀▀    ▀▀  ▀▀▀▀▀▀▀▀  ▀▀   ▀▀▀   ▀▀▀▀▀  
*/
u_int32_t count_tokens(char* command, char separator) {
    if (command == NULL) return 0;
    u_int32_t tokens = 0;

    for (u_int32_t i = 0; i < strlen(command); i++) {
        if (command[i] == separator) tokens++;
    }

    return tokens + 1;
}

#define min(a, b) ((a < b)?a:b)

Token_t* tokenize_with_spaces(char* command, u_int32_t* tokens_len, const char separator) {
    bool state_reading_string = false;
    bool state_reading_token = false;
    u_int32_t token_start = 0, token_end = 0;
    u_int32_t command_len = strlen(command);
    Token_t* tokens;

    *tokens_len = 0;
    for (u_int32_t i = 0; i < command_len; i++) {
        if (command[i] == separator) {
            if (state_reading_string == false && state_reading_token == true) {
                // finishing to read a token
                (*tokens_len)++;
                state_reading_token = false;
            }
            continue;
        } else {
            if (state_reading_token == false)
                // starting to read a token
                state_reading_token = true;
            if (command[i] == '\"') 
                state_reading_string = !state_reading_string;
        }
    }
    if (state_reading_string) {
        // string was never closed
        print_invalid_syntax();
        return NULL;
    }
    if (state_reading_token) (*tokens_len)++;

    //printf("Tokens = %d\n", *tokens_len);

    tokens = (Token_t*)malloc((*tokens_len + 1) * sizeof(Token_t));
    u_int32_t tokens_num = 0;

    state_reading_token = false;
    state_reading_string = false;
    u_int32_t i = 0;
    for (i = 0; i < command_len; i++) {
        if (command[i] == separator) {
            if (state_reading_string == false && state_reading_token == true) {
                // finishing to read a token
                token_end = i;
                // printf("Trying to copy {%d, %d}\n", token_start, token_end);
                tokens[tokens_num] = (Token_t)malloc((token_end - token_start + 1) * sizeof(char));
                memcpy(tokens[tokens_num], command + token_start, token_end - token_start);
                tokens[tokens_num][token_end - token_start] = '\0';
                tokens_num++;
                token_end = token_start = 0;
                state_reading_token = false;
            }
            continue;
        } else {
            if (state_reading_token == false)
                // starting to read a token
                token_start = i;
            // string encountered
            state_reading_token = true;
            if (command[i] == '\"') 
                state_reading_string = !state_reading_string;
        }
    }

    if (state_reading_token) {
        token_end = i;
        tokens[tokens_num] = (Token_t)malloc((token_end - token_start + 1) * sizeof(char));
        memcpy(tokens[tokens_num], command + token_start, token_end - token_start);
        tokens[tokens_num][token_end - token_start] = '\0';
    }


    return tokens;
}

// Will return list of tokens after separating the string by the separator character
// Preserves initial string in it's original state
Token_t* tokenize_limit(char* command, u_int32_t* tokens_len, const char separator, u_int32_t limit) {
    // returns tokens of the command (all words, separated by space)
    if (strlen(command) == 0) return NULL;
    u_int32_t tokens_length = min(count_tokens(command, separator), limit);
    Token_t* tokens = (Token_t*)malloc((tokens_length + 1) * sizeof(Token_t));
    u_int32_t command_len = strlen(command);
    const char sep[] = {separator, '\0'};
    u_int32_t id = 0;
    u_int32_t* zero_ids = (u_int32_t*)malloc((tokens_length + 1) * sizeof(u_int32_t));

    Token_t token = strtok(command, sep);
    zero_ids[id++] = strlen(token);
    u_int32_t i = 0;

    while (token != NULL && i < limit) {
        tokens[i] = (Token_t)malloc((strlen(token) + 1) * sizeof(char));
        strcpy(tokens[i], token);

        token = strtok(NULL, sep);
        if (token != NULL) {
            zero_ids[id] = zero_ids[id - 1] + strlen(token) + 1;
            id++;
        }
        i++;
    }

    // return separators on their respective places
    for (int i = 0; i < id && zero_ids[i] < command_len; i++) {
        command[zero_ids[i]] = separator;
    }

    //printf("%s, %s, %s\n", tokens[0], tokens[1], tokens[2]);
    *tokens_len = tokens_length;
    tokens[tokens_length] = NULL;
    free(zero_ids);

    return tokens;
}

Token_t* tokenize(char* command, u_int32_t* tokens_len, const char separator) {
    return tokenize_limit(command, tokens_len, separator, __UINT32_MAX__);
}


Token_t nth_token(char* string, char separator, u_int32_t n) {
    u_int32_t i = 0;
    const char sep[] = {separator, '\0'};
    Token_t token = strtok(string, sep);

    while (token != NULL && i < n) {
        token = strtok(NULL, sep);
        i++;
    }

    if (i == n) return token;

    return NULL;
}

void clean_tokens(Token_t* tokens, u_int32_t tokens_length) {
    for (u_int32_t i = 0; i < tokens_length; i++) {
        if (tokens[i] != NULL) {
            // printf("Freeing: %s\n", tokens[i]);
            free(tokens[i]);
        }
    }
    free(tokens);
}


bool print_blocked_syscall_arguments(reg_t syscall_num, pid_t pid, struct user_regs_struct regs) {
    const Syscall_arg_type* types = get_syscall_argument_types(syscall_num);
    const reg_t raw_arguments[6] = {regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9};
    char* str_arguments[6] = {};
    const u_int32_t DEFAULT_BUFER_LEN = 20;
    char* buffer = (char*)malloc((DEFAULT_BUFER_LEN + 1) * sizeof(char));
    const char* syscall_args_print_formats[] = {NULL, "%d", "%u", "%lld", "%u", "\"%s\"", "0x%x", "0x%x"};
    bool must_be_blocked = true; // entering this function automatically means, that I must assume blocked syscall

    u_int8_t buf_len = 0;
    u_int8_t argument_num = 0;
    u_int8_t i = 0;

    //puts("print_blocked_syscall_arguments");
    //fflush(stdout);

    //memset(buffer, '\0', DEFAULT_BUFER_LEN + 1);

    // collect arguments in form of arrays of strings
    for (i = 0; types[i] != ___NONE_TYPE && i < 6; i++) {
        memset(buffer, '\0', DEFAULT_BUFER_LEN + 1);
        buf_len = 0;
        
        switch(types[i]) {
        case INT_32_TYPE:
        case UINT_32_TYPE:
        case INT_64_TYPE:
        case UINT_64_TYPE:
        case ADDRESS_TYPE:
        case OTHER_TYPE:{
            buf_len = sprintf(buffer, syscall_args_print_formats[types[i]], raw_arguments[i]);
            str_arguments[i] = (char*)malloc((buf_len + 1) * sizeof(char));
            strcpy(str_arguments[i], buffer);
            break;
        }
        case STRING_TYPE:{
            char c = 1;
            u_int32_t j = 0;

            while (c != '\0') {
                c = ptrace(PTRACE_PEEKDATA, pid, raw_arguments[i] + buf_len * sizeof(char), 0);
                if (c == -1) {
                    // perror("PTRACE_PEEKDATA error");
                    return must_be_blocked;
                }
                buf_len++;
            }
            // resize buffer if needed to capture all characters
            if (buf_len > DEFAULT_BUFER_LEN) 
                buffer = (char*)realloc(buffer, (buf_len + 1) * sizeof(char));
            for (j = 0; j < buf_len; j++) {
                buffer[j] = ptrace(PTRACE_PEEKDATA, pid, raw_arguments[i] + j * sizeof(char), 0);
                if (buffer[j] == -1) {
                    // perror("PTRACE_PEEKDATA error");
                    return must_be_blocked;
                }
            }
            buffer[buf_len] = '\0';

            //printf("\n%s\n", buffer);
            str_arguments[i] = (char*)malloc((buf_len + 2 + 1) * sizeof(char));
            sprintf(str_arguments[i], syscall_args_print_formats[types[i]], buffer);
            if (buf_len > DEFAULT_BUFER_LEN) buffer = (char*)realloc(buffer, (DEFAULT_BUFER_LEN + 1) * sizeof(char));
            break;
        }
        }
    }
    argument_num = i;

    // check if syscall arguments actually are forbidden
    for (i = 0; i < argument_num && (*get_rules_for_syscall_id(syscall_num))[i] != NULL; i++) {
        char* forbidden_value = (*get_rules_for_syscall_id(syscall_num))[i];
        // printf("Forbidden: %s, got: %s\n", forbidden_value, str_arguments[i]);
        if (strcmp(forbidden_value, str_arguments[i]) != 0) {
            must_be_blocked = false; // single mismatch mean that syscall should not be blocked
            break;
        }
    }

    if (must_be_blocked)
        print_blocked_syscall(get_name_for_syscall_id(syscall_num), argument_num, str_arguments[0], str_arguments[1], str_arguments[2], str_arguments[3], str_arguments[4], str_arguments[5]);

    for (int i = 0; i < argument_num; i++) {
        free(str_arguments[i]);
    }

    free(buffer);

    fflush(stdout);
    return must_be_blocked;
}

/*
 ▄▄▄▄▄▄    ▄▄▄▄▄▄▄▄     ▄▄     ▄▄▄▄▄     ▄▄▄▄▄▄▄▄  ▄▄▄▄▄▄      ▄▄▄▄   
 ██▀▀▀▀██  ██▀▀▀▀▀▀    ████    ██▀▀▀██   ██▀▀▀▀▀▀  ██▀▀▀▀██  ▄█▀▀▀▀█  
 ██    ██  ██          ████    ██    ██  ██        ██    ██  ██▄      
 ███████   ███████    ██  ██   ██    ██  ███████   ███████    ▀████▄  
 ██  ▀██▄  ██         ██████   ██    ██  ██        ██  ▀██▄       ▀██ 
 ██    ██  ██▄▄▄▄▄▄  ▄██  ██▄  ██▄▄▄██   ██▄▄▄▄▄▄  ██    ██  █▄▄▄▄▄█▀ 
 ▀▀    ▀▀▀ ▀▀▀▀▀▀▀▀  ▀▀    ▀▀  ▀▀▀▀▀     ▀▀▀▀▀▀▀▀  ▀▀    ▀▀▀  ▀▀▀▀▀  
*/

Token_t* read_rules_from_file(Token_t filename) {
    Token_t* rules = NULL;
    u_int32_t rules_len = 0;
    FILE* rules_file = fopen(filename, "r");

    if (rules_file == NULL) {
        print_execution_error();
        return NULL;
    }

    u_int32_t arguments_number = 0;
    char* arguments[] = {NULL, NULL, NULL, NULL, NULL, NULL}; // 6 arguments to every rules entry
    char* line = NULL;
    size_t line_length = 0;
    const char* line_pattern = "^deny:\\w+\\s*";
    const char* arg_pattern = "(arg\\d+=\".+?\")|(arg\\d+=[^\\s^\"]+)";
    ssize_t bytes_read = 0;

    while (bytes_read != EOF) {
        bytes_read = getline(&line, &line_length, rules_file);
        if (bytes_read == EOF) {
            break;
        }
        line[bytes_read - 1] = '\0';
        if (strlen(line) < 2 || check_regex(line, line_pattern) != 0) continue;

        u_int32_t tokens_length = 0;
        Token_t* tokens = tokenize_with_spaces(nth_token(line, ':', 1), &tokens_length, ' ');

        char* syscall_name = tokens[0];
        char** raw_arguments = tokens + 1;
        arguments_number = 0;

        if (raw_arguments != NULL) {
            // puts("Arguments:");
            for (u_int32_t i = 1; i < tokens_length; i++){
                check_regex(tokens[i], arg_pattern);
                arguments[i - 1] = nth_token(tokens[i], '=', 1);
                arguments_number++;
                // printf("%s ", arguments[i - 1]);
            }
            // printf("\nGot %d arguments\n", arguments_number);
            fflush(stdout);
        } else {
            // printf("raw_arguments = NULL\n");
            fflush(stdout);
        }

        set_rules_for_syscall_name(syscall_name, arguments, arguments_number);
        
        clean_tokens(tokens, tokens_length);
    }

    free(line);
    //if (line != NULL) free(line);

    fclose(rules_file);
}

char* read_command_from_terminal(Token_t** lines, u_int32_t* lines_num) {
    char* raw_command = NULL;
    char* processed_raw_command = NULL;
    const char* NEW_LINE_SYMBOL = "\\n";
    bool state_reading_expression = false;
    size_t command_length = 0;
    ssize_t bytes_read = getline(&raw_command, &command_length, stdin);
    if (bytes_read == -1) {
        global_state.EXIT_GRACEFULLY = true;
        return NULL;
    }
    //printf("Read command: %s\n", raw_command);
    processed_raw_command = (char*)malloc((bytes_read + 1) * sizeof(char));

    char* src = raw_command;
    char* dest = processed_raw_command;
    *lines_num = 0;

    for (; *src != '\0' && *src != '\n'; src++) {
        if (memcmp(src, NEW_LINE_SYMBOL, strlen(NEW_LINE_SYMBOL)) == 0) (*lines_num)++;
        if (*src == ' ') {
            if (
                dest == processed_raw_command || 
                *(dest - 1) == ' ' || // spaces must not be consequent
                *(dest - 1) == '|' || // space must not follow the pipe
                *(dest - 1) == '>' // spaces must not follow stdout redirection symbol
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

    if (processed_raw_command[processed_length - 1] == ' ') {
        processed_length--;
    }

    processed_raw_command[processed_length] = '\0';

    //printf("Lines num: %d", *lines_num);

    if (*lines_num > 0) {
        *lines = (Token_t*)malloc((*lines_num + 1) * sizeof(Token_t));
        // printf("Read command: %s\n", processed_raw_command);

        Token_t token = strtok(processed_raw_command, "\\n");

        u_int32_t i = 0;

        while (token != NULL) {
            (*lines)[i] = (Token_t)malloc((strlen(token) + 1) * sizeof(char));
            strcpy((*lines)[i], token);

            token = strtok(NULL, "\\n");
            i++;
        }

        (*lines)[*lines_num] = NULL;
    }

    free(raw_command);

    return processed_raw_command;
}

char* get_next_command_line(Token_t** lines_queue, u_int32_t* lines_queue_len, u_int32_t* current_index) {
    char* result;

    if (*lines_queue != NULL && *current_index < *lines_queue_len) {
        result = (*lines_queue)[*current_index];
        (*current_index)++;
        return result;
    } else {
        clean_tokens(*lines_queue, *lines_queue_len);
        *current_index = 0;
        *lines_queue_len = 0;
        result = read_command_from_terminal(lines_queue, lines_queue_len);
        if (*lines_queue != NULL && *lines_queue_len > 0) {
            free(result);
            //result = (char*)malloc((strlen((*lines_queue)[*current_index]) + 1) * sizeof(char));
            //strcpy(result, (*lines_queue)[*current_index]);
            result = (*lines_queue)[*current_index];
            (*current_index)++;
        }
        return result;
    }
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

void handle_buildin_cd(Token_t* tokens, u_int32_t tokens_leng) {
    if (tokens_leng != 2) {
        print_invalid_syntax();
        return;
    }
    char* path_with_home = NULL;
    char* path = tokens[1];

    if (path[0] == '~') {
        // home directory
        char* home_dir = getenv("HOME");
        path_with_home = (char*)malloc((strlen(home_dir) + strlen(path)) * sizeof(char));
        strcpy(path_with_home, home_dir);
        strcpy(path_with_home + strlen(home_dir), path + 1);
        path = path_with_home;
    }

    setenv("PWD", path, 1);

    if (chdir(path) == -1) {
        print_execution_error();
    }
    if (path_with_home != NULL) free(path_with_home);
}

void handle_buildin_env(Token_t* tokens,  u_int32_t tokens_leng) {
    // printf("Do env\n");
    for (char** env_var = __environ; *env_var != NULL; env_var++) {
        puts(*env_var);
    }
}

void handle_buildin_export(Token_t* tokens, u_int32_t tokens_leng) {
    // printf("Do export\n");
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

void handle_buildin_exit(Token_t* tokens, u_int32_t tokens_leng) {
    global_state.EXIT_GRACEFULLY = true;
}

void handle_buildin_sandbox(Token_t* tokens, u_int32_t tokens_leng) {
    if (tokens_leng < 2) {
        print_invalid_syntax();
    }

    // puts("Executing sandbox");
    read_rules_from_file(tokens[1]);

    global_state.mode = SANDBOX;
}

Cmd_Handler_map_entry_t cmd_handler_map[] = {
    {"cd", handle_buildin_cd},
    {"export", handle_buildin_export},
    {"exit", handle_buildin_exit},
    {"sandbox", handle_buildin_sandbox}
    //{"env", handle_buildin_env}
};

const size_t cmd_handler_map_size = sizeof(cmd_handler_map) / sizeof(Cmd_Handler_map_entry_t);

Handler_fn find_buildin_handler(Token_t cmd){
    for (u_int32_t i = 0; i < cmd_handler_map_size; i++) {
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

void execute_buildin_command(Token_t* tokens, u_int32_t tokens_length, CommandExecutionResult_t* execution_result) {
    Handler_fn handler = find_buildin_handler(tokens[0]);

    if (handler == NULL) {
        print_command_not_found();
    }

    handler(tokens, tokens_length);
}

bool check_rules(struct user_regs_struct regs){
    reg_t syscall_num = regs.orig_rax; // Syscall number is stored in orig_rax (x86_64)
    reg_t arguments[] = {regs.rdi};

    if (get_rules_for_syscall_id(syscall_num) != NULL && 
        *get_rules_for_syscall_id(syscall_num) != NULL
    ) return true;
}

// TODO: refactor this
Trace_result run_tracer(pid_t pid, pid_t group_id) {
    int status;
    bool in_syscall = false;

    // Wait for the child to stop (first stop is right after PTRACE_TRACEME)
    if (waitpid(pid, &status, 0) == -1) {
        // perror("tracer initial waitpid failed");
        return UNKNOWN_ERROR;
    }

        if (ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACESYSGOOD) == -1) {
        // perror("PTRACE_SETOPTIONS failed");
        return UNKNOWN_ERROR;
    }

    while (WIFSTOPPED(status)) {
        struct user_regs_struct regs;

        if (ptrace(PTRACE_GETREGS, pid, 0, &regs) == -1) {
            // perror("PTRACE_GETREGS failed");
            return UNKNOWN_ERROR;
        }

        if (WSTOPSIG(status) & 0x80 || !in_syscall) {
            reg_t syscall_num = regs.orig_rax; // Syscall number is stored in orig_rax (x86_64)

            if (get_rules_for_syscall_id(syscall_num) != NULL && 
                *get_rules_for_syscall_id(syscall_num) != NULL
            ){
                // syscall propably should be blocked
                // fprintf(stdout, "\n[TRACE %d] syscall %s\n", pid, get_name_for_syscall_id(syscall_num));
                // fflush(stderr);
                bool must_be_blocked = print_blocked_syscall_arguments(syscall_num, pid, regs);

                if (must_be_blocked){
                    // syscall really should be blocked, exiting
                    if (group_id > 0) {
                        if (kill(-group_id, SIGKILL) == -1) { // killing all other processes in the group instantly
                            // perror("kill(-pgid, SIGSYS) failed");
                            // Fallback to exit_group on the tracee if group kill fails (unlikely)
                            regs.orig_rax = 231; regs.rdi = 2;
                            ptrace(PTRACE_SETREGS, pid, 0, &regs);
                            ptrace(PTRACE_CONT, pid, 0, 0);
                        }
                        return BLOCKED_SYSCALL;
                    }                    
                    regs.orig_rax = 231;
                    regs.rdi = 1;

                    if (ptrace(PTRACE_SETREGS, pid, 0, &regs) == -1) {
                        // perror("PTRACE_SETREGS failed during exit_group substitution");
                        return UNKNOWN_ERROR;
                    }

                    if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) {
                        // perror("PTRACE_CONT failed after exit_group substitution");
                        return 1;
                    }

                    return BLOCKED_SYSCALL;
                }
            }
                //fprintf(stderr, "\n[TRACE %d] Entry: %ld (%ld)", pid, syscall_num, *get_rules_for_syscall_id(syscall_num));

            in_syscall = true; 
        } 
        
        else {
            long return_value = regs.rax; 

            //fprintf(stderr, " -> Ret: %ld", return_value);
            
            in_syscall = false; 
        }
        
        // Resume execution and wait for the next syscall stop
        if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1) {
            // perror("PTRACE_SYSCALL failed");
            
            
            
            break; 
        }
        
        // Wait for the tracee to stop again (either due to syscall or termination)
        if (waitpid(pid, &status, 0) == -1) {
            
            // perror("tracer subsequent waitpid failed");
            return UNKNOWN_ERROR;
        }

        // If the child terminated, exit the tracing loop
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            // fprintf(stderr, "\n[TRACE %d] Command terminated.\n", pid);
            // fflush(stderr);
            break;
        }
    }

    // fprintf(stderr, "\n[TRACE] Exiting the trace gracefully. \n");
    // fflush(stderr);
    
    return SUCCESS;
}

// Executes custom (non-buildin) command from executable file
void execute_custom_command(Token_t* tokens, u_int32_t tokens_length, CommandExecutionResult_t* execution_result, int* pid, int* prev_pipe_read_fd, bool is_last, bool is_single, pid_t group_id){
    int pipefd[2];

    if (is_single) {
        pipefd[0] = STDIN_FILENO;
        pipefd[1] = STDOUT_FILENO;
    }

    if (!is_single && is_last) {
        if (pipe(pipefd) == -1) {
            // perror("pipe creation failed");
            print_execution_error();
            // Attempt to clean up and continue waiting for launched children
            exit(1);
        }
    }
        
    *pid = fork();

    if (*pid == -1) {
        // perror("fork failed");
        print_execution_error();
        // Clean up resources and exit loop
        exit(1);
    }

    if (IS_CHILD(*pid)) {
        // printf("Child %s\n", tokens[0]);
        if (group_id > 0) {
            if (setpgid(0, group_id) == -1) { // add child process to the process group
                // perror("Tracer setpgid to job_pgid failed");
                _exit(1);
            }
        }

        if (*prev_pipe_read_fd != STDIN_FILENO) {
            // Redirect    //  stdin (FD 0) to the read end of the previous pipe
            if (dup2(*prev_pipe_read_fd, STDIN_FILENO) == -1) {
                _exit(1);
            }
            // Child closes its inherited copy of the previous pipe's read end
            close(*prev_pipe_read_fd); 
        }

        // If the output needs to go to a pipe
        if (!is_single && is_last) {
            // Redirect stdout (FD 1) to the write end of the current pipe
            if (dup2(pipefd[1], STDOUT_FILENO) == -1) {
                _exit(1);
            }
            // Child closes its inherited copies of the current pipe's FDs
            close(pipefd[1]); // Close write end (copied to FD 1)
            close(pipefd[0]); // Close read end (not needed by writer)
        }

        u_int32_t stdout_targets_num;
        int* stdout_targets = find_stdout_redirect_targets(tokens, tokens_length, &stdout_targets_num);
        if (stdout_targets_num > 0 && dup2(stdout_targets[stdout_targets_num - 1], STDOUT_FILENO) == -1) {
            _exit(1);
        }
        for (u_int32_t i = 0; i < stdout_targets_num; i++) {
            close(stdout_targets[i]);
        }

        if (is_buildin(tokens[0])) {
            _exit(0); // don't do anything, exit immediately
        } else {
            if (execvp_ignore_redirect(tokens[0], tokens, tokens_length) == -1) {
                // perror("execvp failed");
                /*
                When execvp() fails I must check if it was due to non-existing command,
                if it was -> I'm exiting with 127 (command not found), 
                otherwise just exiting with general error
                Then let the PARENT handle the error, depending on the exit code
                */

                if (errno == ENOENT) {
                    // desired command wasn't found
                    _exit(127);
                } else {
                    // general error
                    _exit(1);
                }
            }
        }
    } else {

        // since the child now owns the necessary FD 0 copy).
        if (*prev_pipe_read_fd != STDIN_FILENO) {
            close(*prev_pipe_read_fd);
        }
        
        if (!is_single && is_last) {
            
            
            close(pipefd[1]); 

            // Store the read end for the next iteration's input
            *prev_pipe_read_fd = pipefd[0];
        }
    }
}

void trace_custom_command(Token_t* tokens, u_int32_t tokens_length, CommandExecutionResult_t* execution_result, int* pid, int* prev_pipe_read_fd, int pipefd[2], bool is_last, bool is_single, pid_t group_id) {
    *pid = fork(); // creating Tracer process, now Main process will wait for it to finish execution

    if (*pid == -1) {
        // perror("Fork failed");
        return;
    }

    if (IS_CHILD(*pid)) { // TRACER

        pid_t tracee_pid;

        if (group_id > 0){
            if (setpgid(0, group_id) == -1) { // add tracer to the process group
                // perror("Tracer setpgid to job_pgid failed");
                _exit(1);
            }
        }
            //write_to_terminal("Tracer\n");
            
        if (is_single) {
            pipefd[0] = STDIN_FILENO;
            pipefd[1] = STDOUT_FILENO;
        }

        tracee_pid = fork();

        if (tracee_pid == -1) {
            // perror("fork failed");
            print_execution_error();
            // Clean up resources and exit loop
            exit(1);
        }

        if (IS_CHILD(tracee_pid)) { // TRACEE
            // printf("Child %s\n", tokens[0]);
            if (group_id > 0) {
                if (setpgid(0, group_id) == -1) { // add child process to the process group
                    // perror("Tracer setpgid to job_pgid failed");
                       _exit(1);
                }
            }

            if (*prev_pipe_read_fd != STDIN_FILENO) {
                // Redirect    //  stdin (FD 0) to the read end of the previous pipe
                if (dup2(*prev_pipe_read_fd, STDIN_FILENO) == -1) {
                    _exit(1);
                }
                // Child closes its inherited copy of the previous pipe's read end
                close(*prev_pipe_read_fd); 
            }

            // If the output needs to go to a pipe
            if (!is_single && is_last) {
                // Redirect stdout (FD 1) to the write end of the current pipe
                if (dup2(pipefd[1], STDOUT_FILENO) == -1) {
                    _exit(1);
                }
                
                close(pipefd[1]); // Close write end (copied to FD 1)
                close(pipefd[0]); // Close read end (not needed by writer)
            }

            u_int32_t stdout_targets_num;
            int* stdout_targets = find_stdout_redirect_targets(tokens, tokens_length, &stdout_targets_num);
            if (stdout_targets_num > 0 && dup2(stdout_targets[stdout_targets_num - 1], STDOUT_FILENO) == -1) {
                _exit(1);
            }
            for (u_int32_t i = 0; i < stdout_targets_num; i++) {
                close(stdout_targets[i]);
            }

            if (is_buildin(tokens[0])) {
                _exit(0); // don't do anything, exit immediately
            } else {
                if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) {
                    // perror("PTRACE_TRACEME failed");
                    _exit(1);
                }
                kill(getpid(), SIGSTOP);

                if (execvp_ignore_redirect(tokens[0], tokens, tokens_length) == -1) {
                    // perror("execvp failed");
                    /*
                    When execvp() fails I must check if it was due to non-existing command,
                    if it was -> I'm exiting with 127 (command not found), 
                    otherwise just exiting with general error
                    Then let the PARENT handle the error, depending on the exit code
                    */

                    if (errno == ENOENT) {
                        // desired command wasn't found
                        _exit(127);
                    } else {
                        // general error
                        _exit(1);
                    }
                }
            }
        } else {

            // since the child now owns the necessary FD 0 copy).
            if (*prev_pipe_read_fd != STDIN_FILENO) {
                close(*prev_pipe_read_fd);
            }

            if (!is_single && is_last) {
                
                
                close(pipefd[1]); 
                close(pipefd[0]);
                
                
            }

            Trace_result tracer_result = run_tracer(tracee_pid, group_id);
            int tracee_status;

            waitpid(tracee_pid, &tracee_status, 0); 

            if (tracer_result == SUCCESS) {
                _exit(SUCCESS);
            }

            // fprintf(stderr, "Tracee [%d] exited with code %d, result = %d\n", tracee_pid, tracee_status, tracer_result);
            // fflush(stderr);
            if (tracer_result == BLOCKED_SYSCALL) {
                //fprintf(stderr, "Syscall was blocked by tracer!\n");
                _exit(SUCCESS);
            }
            if (tracer_result != SUCCESS && WIFEXITED(tracee_status)) {
                // Tracing succeeded, and Tracee exited normally (status 0-255).
                _exit(WEXITSTATUS(tracee_status));
            } else if (WIFSIGNALED(tracee_status)) {
                int term_sig = WTERMSIG(tracee_status);
                 
                
                if (term_sig == SIGKILL) {
                    // fprintf(stderr, "\n[TRACE %d] ** SECURITY VIOLATION **: Job terminated by SIGKILL (%d - Bad Syscall).\n", tracee_pid, term_sig);
                    // fprintf(stderr, "Reporting standard shell exit code for signal termination (128 + %d = %d).\n", term_sig, 128 + term_sig);
                    // fflush(stderr);
                    _exit(128 + term_sig); 
                }
                else if (tracer_result == 0) {
                    // fprintf(stderr, "\n[TRACE %d] WARNING: Tracee terminated by signal %d (assumed ptrace artifact), enforcing Exit Code 0 (Logical Success).\n", tracee_pid, term_sig);
                    // fflush(stderr);
                    _exit(0);
                } else {
                    // fprintf(stderr, "\n[TRACE %d] ERROR: Tracee terminated by real signal %d. Reporting Exit Code 128+%d.\n", tracee_pid, term_sig, term_sig);
                    // fflush(stderr);
                    _exit(128 + term_sig); 
                }
            } else {
                // Fallback for unexpected status (e.g., still stopped).
                _exit(1); 
            }
            _exit(tracer_result);
        }

        //_exit(0);
    } else {
        // MAIN PROCESS
        return;
    }
}

/*
   ▄▄▄▄     ▄▄▄▄▄▄   ▄▄▄   ▄▄     ▄▄▄▄   ▄▄        ▄▄▄▄▄▄▄▄               ▄▄▄▄   ▄▄▄  ▄▄▄  ▄▄▄▄▄    
 ▄█▀▀▀▀█    ▀▀██▀▀   ███   ██   ██▀▀▀▀█  ██        ██▀▀▀▀▀▀             ██▀▀▀▀█  ███  ███  ██▀▀▀██  
 ██▄          ██     ██▀█  ██  ██        ██        ██                  ██▀       ████████  ██    ██ 
  ▀████▄      ██     ██ ██ ██  ██  ▄▄▄▄  ██        ███████             ██        ██ ██ ██  ██    ██ 
      ▀██     ██     ██  █▄██  ██  ▀▀██  ██        ██                  ██▄       ██ ▀▀ ██  ██    ██ 
 █▄▄▄▄▄█▀   ▄▄██▄▄   ██   ███   ██▄▄▄██  ██▄▄▄▄▄▄  ██▄▄▄▄▄▄             ██▄▄▄▄█  ██    ██  ██▄▄▄██  
  ▀▀▀▀▀     ▀▀▀▀▀▀   ▀▀   ▀▀▀     ▀▀▀▀   ▀▀▀▀▀▀▀▀  ▀▀▀▀▀▀▀▀               ▀▀▀▀   ▀▀    ▀▀  ▀▀▀▀▀  
*/

// Executes single command, that is not part of the pipeline
CommandExecutionResult_t* execute_single_command(char* command, CommandExecutionResult_t* execution_result) {
    u_int32_t tokens_length;
    Token_t* tokens = tokenize(command, &tokens_length, ' ');

    if (is_buildin(tokens[0])) {
        execute_buildin_command(tokens, tokens_length, execution_result);
    } else {
        int pid;
        int prev_pipe_read_fd = STDIN_FILENO;
        bool syscall_was_blocked = false;

        if (global_state.mode == SANDBOX) {
            int pipefd[2];
            trace_custom_command(
                tokens, tokens_length, execution_result, 
                &pid, &prev_pipe_read_fd, pipefd,
                true, IS_SINGLE_COMMAND, 0
            );
        } else{
            execute_custom_command(
                tokens, tokens_length, execution_result, 
                &pid, &prev_pipe_read_fd, 
                true, IS_SINGLE_COMMAND, 0
            );
        }

        wait_child_finish(pid);
    }
    clean_tokens(tokens, tokens_length);

    return execution_result;
}

char* find_nth_char(char* string, char entry, u_int32_t n) {
    u_int32_t i = 0;
    u_int32_t count = 0;

    for (i = 0; string[i] != '\0'; i++){
        if (i == entry) count++;
        if (count == n) return string + i;
    }
    return string + i;
}

/*                                                                                                       
 ▄▄▄▄▄▄▄▄  ▄▄    ▄▄  ▄▄        ▄▄               ▄▄▄▄▄▄     ▄▄▄▄▄▄   ▄▄▄▄▄▄    ▄▄         ▄▄▄▄▄▄   ▄▄▄   ▄▄  ▄▄▄▄▄▄▄▄ 
 ██▀▀▀▀▀▀  ██    ██  ██        ██               ██▀▀▀▀█▄   ▀▀██▀▀   ██▀▀▀▀█▄  ██         ▀▀██▀▀   ███   ██  ██▀▀▀▀▀▀ 
 ██        ██    ██  ██        ██               ██    ██     ██     ██    ██  ██           ██     ██▀█  ██  ██       
 ███████   ██    ██  ██        ██               ██████▀      ██     ██████▀   ██           ██     ██ ██ ██  ███████  
 ██        ██    ██  ██        ██               ██           ██     ██        ██           ██     ██  █▄██  ██       
 ██        ▀██▄▄██▀  ██▄▄▄▄▄▄  ██▄▄▄▄▄▄         ██         ▄▄██▄▄   ██        ██▄▄▄▄▄▄   ▄▄██▄▄   ██   ███  ██▄▄▄▄▄▄ 
 ▀▀          ▀▀▀▀    ▀▀▀▀▀▀▀▀  ▀▀▀▀▀▀▀▀         ▀▀         ▀▀▀▀▀▀   ▀▀        ▀▀▀▀▀▀▀▀   ▀▀▀▀▀▀   ▀▀   ▀▀▀  ▀▀▀▀▀▀▀▀
*/

pid_t start_dummy_leader() {
    pid_t pid = fork();
    
    if (pid == -1) {
        // perror("fork failed for dummy leader");
        return -1;
    }

    if (pid == 0) {
        
        
        if (setpgid(0, 0) == -1) {
            // perror("setpgid(0,0) failed in dummy leader");
            _exit(1);
        }
        
        
        for (int fd = 0; fd < 3; fd++) close(fd); 
        
        
        char *cmd[] = {"sleep", "9999999", NULL}; 
        if (execvp(cmd[0], cmd) == -1) {
            // perror("execvp failed for dummy leader");
            _exit(127);
        }
    }
    
    return pid;
}

// Executes full pipeline of commands (series of commands, connected by pipes '|')
CommandExecutionResult_t* execute_commands_worflow(char* _raw_command, CommandExecutionResult_t* result) {
    u_int32_t num_cmds;
    Token_t* commands;
    u_int32_t i;
    u_int32_t len;
    char* raw_command = _raw_command;

    Token_t* tokens = tokenize_limit(raw_command, &len, ' ', 2);
    if (strcmp(tokens[0], cmd_handler_map[cmd_handler_map_size - 1].cmd) == 0) {
        // first instruction perris a "sandbox"

        if (len < 2) {
            print_invalid_syntax();
            clean_tokens(tokens, len);
            return result;
        }
        raw_command = _raw_command + strlen(tokens[0]) + strlen(tokens[1]) + 2;

        handle_buildin_sandbox(tokens, len);
    }

    clean_tokens(tokens, len);
    len = 0;
    commands = tokenize(raw_command, &num_cmds, '|');
    // prev_pipe_read_fd holds the file descriptor for the read end of the pipe 
    
    int prev_pipe_read_fd = STDIN_FILENO;
    
    if (num_cmds == 0 || commands == NULL) return result;

    if (num_cmds == 1) {
        // it's a single command
        execute_single_command(raw_command, result);
        // puts("Cleaninig tokens");
        // printf("%u, %u", commands[0], raw_command);
        clean_tokens(commands, num_cmds);
        return result;
    }

    // it's a pipeline of commands
    pid_t pids[num_cmds]; // To store all child PIDs for later waiting

    pid_t group_id = start_dummy_leader();
    // printf("Started leader %d\n", group_id);

    // printf("Command number: %d\n", num_cmds);
    for (i = 0; i < num_cmds; i++) {
        //execute_single_command(commands[i], result, &pids[i], &prev_pipe_read_fd, (i < num_cmds - 1));   
        u_int32_t tokens_length;
        Token_t* tokens = tokenize(commands[i], &tokens_length, ' ');

        if (global_state.mode == SANDBOX) {
            int pipefd[2];
            bool is_last = (i >= num_cmds - 1);

            if (!is_last) {
                if (pipe(pipefd) == -1) {
                    // perror("pipe creation failed");
                    print_execution_error();
                    // Attempt to clean up and continue waiting for launched children
                    exit(1);
                }
            }
            trace_custom_command(
                tokens, tokens_length, result, 
                &pids[i], &prev_pipe_read_fd, pipefd,
                (i < num_cmds - 1), IS_NOT_SINGLE_COMMAND, group_id
            );
            if (pids[i] == -1) {
                if (prev_pipe_read_fd != STDIN_FILENO) 
                    close(prev_pipe_read_fd);
                if (!is_last) { 
                    close(pipefd[0]); 
                    close(pipefd[1]); 
                }
                break;
            }
            if (prev_pipe_read_fd != STDIN_FILENO) {
                close(prev_pipe_read_fd);
            }

            if (!is_last) {
                // Parent closes its copy of the write end (pipefd[1])
                close(pipefd[1]);
                // Parent saves its copy of the read end to be the input for the next command
                prev_pipe_read_fd = pipefd[0];
            }
        } else
            execute_custom_command(
                tokens, tokens_length, result, 
                &pids[i], &prev_pipe_read_fd, 
                (i < num_cmds - 1), IS_NOT_SINGLE_COMMAND, 0
            );

        // puts("Cleaninig tokens");
        clean_tokens(tokens, tokens_length);
    }

    if (prev_pipe_read_fd != STDIN_FILENO) {
        close(prev_pipe_read_fd); 
    }

    for (u_int32_t j = 0; j < num_cmds; j++) {
        wait_child_finish(pids[j]);
    }

    if (group_id > 0) {
        int status;
        // fprintf(stderr, "\n[PGID] Killing permanent dummy leader (PID %d) now that the job is finished.\n", group_id);
        // fflush(stderr);
        // Use SIGKILL to terminate the sleep process quickly
        if (kill(group_id, SIGKILL) == -1 && errno != ESRCH) {
            // perror("kill dummy leader failed");
        }
        // Wait for it to be reaped to avoid zombies
        waitpid(group_id, &status, 0); 
    }

    // puts("Cleaning commands");
    clean_tokens(commands, num_cmds);
    return result;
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
    u_int32_t lines_num = 0;
    u_int32_t current_line = 0;
    Token_t* lines_queue;

    init_environment();

    while(1) {
        if (current_line == lines_num)
            print_prompt();

        //printf("My PID: %d\n", getpid());

        raw_command = get_next_command_line(&lines_queue, &lines_num, &current_line);

        if (raw_command != NULL){
            //execute_single_command(raw_command, &result);
            if (check_command(raw_command) == false){
                print_invalid_syntax();
            } else {
                execute_commands_worflow(raw_command, &result);
            }
        }

        if (result.global_error) {
            print_execution_error();
            clean_tokens(lines_queue, lines_num);
            cleanup(raw_command);
            clean_syscall_rules();
            exit(1);
        } else if (global_state.EXIT_GRACEFULLY) {
            clean_syscall_rules();
            clean_tokens(lines_queue, lines_num);
            //cleanup(raw_command);
            exit(0);
        }

        //cleanup(raw_command);
        reset_syscall_rules();
        global_state.mode = NORMAL;
    }
    clean_syscall_rules();

    return 0;
}
