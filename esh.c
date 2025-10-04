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

#define IS_SINGLE_COMMAND true
#define IS_NOT_SINGLE_COMMAND false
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

typedef void (*Handler_fn)(Token_t*, u_int32_t);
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

void write_to_terminal(const char *message) {
    // 1. Open the controlling terminal device file.
    // O_WRONLY: Open for writing.
    int tty_fd = open("/dev/tty", O_WRONLY);

    if (tty_fd == -1) {
        // If /dev/tty cannot be opened (rare, maybe running without a terminal),
        // we fall back to printing to stderr, which is usually the next best thing.
        perror("Error opening /dev/tty. Falling back to stderr");
        fprintf(stderr, "[Fallback Message]: %s\n", message);
        return;
    }

    // 2. Write the message content.
    ssize_t len = strlen(message);
    // We use the write() system call on the new tty_fd.
    ssize_t bytes_written = write(tty_fd, message, len);

    if (bytes_written == -1 || bytes_written < len) {
        // Handle partial write or error during write (optional, but good practice)
        perror("Error writing to /dev/tty");
    }
    
    // 3. Close the file descriptor.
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
}

void cleanup(char* raw_command){
    if (raw_command != NULL)
        free(raw_command);
}

u_int32_t count_tokens(char* command, char separator) {
    if (command == NULL) return 0;
    u_int32_t tokens = 0;

    for (u_int32_t i = 0; i < strlen(command); i++) {
        if (command[i] == separator) tokens++;
    }

    return tokens + 1;
}

Token_t* tokenize(char* command, u_int32_t* tokens_len, const char separator) {
    // returns tokens of the command (all words, separated by space)
    u_int32_t tokens_length = count_tokens(command, separator);
    Token_t* tokens = (Token_t*)malloc((tokens_length + 1) * sizeof(Token_t));
    const char sep[] = {separator, '\0'};

    Token_t token = strtok(command, sep);
    u_int32_t i = 0;

    while (token != NULL) {
        //tokens[i] = token;
        tokens[i] = (Token_t)malloc(strlen(token) * sizeof(char));
        strcpy(tokens[i], token);

        token = strtok(NULL, sep);
        i++;
    }

    //printf("%s, %s, %s\n", tokens[0], tokens[1], tokens[2]);
    *tokens_len = tokens_length;
    tokens[tokens_length] = NULL;

    return tokens;
}

void clean_tokens(Token_t* tokens, u_int32_t tokens_length) {
    for (u_int32_t i = 0; i < tokens_length; i++) {
        if (tokens[i] != NULL) {
            printf("Freeing: %s\n", tokens[i]);
            free(tokens[i]);
        }
    }
    free(tokens);
}

char* read_command_from_terminal() {
    char* raw_command = NULL;
    char* processed_raw_command = NULL;
    size_t command_length = 0;
    ssize_t bytes_read = getline(&raw_command, &command_length, stdin);
    const char* pattern = "^(\\s*\\|+)|(\\|+\\s*\\|+)|(<+)|(>{2,})|(\\|+\\s*)$"; // multiple pipes in row or spaces between pipes

    if (check_regex(raw_command, pattern) == 0) {
        print_invalid_syntax();
        free(raw_command);
        return NULL;
    }

    processed_raw_command = (char*)malloc((bytes_read + 1) * sizeof(char));

    char* src = raw_command;
    char* dest = processed_raw_command;

    for (; *src != '\0' && *src != '\n'; src++) {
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

    free(raw_command);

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

void handle_buildin_cd(Token_t* tokens, u_int32_t tokens_leng) {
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

void handle_buildin_env(Token_t* tokens,  u_int32_t tokens_leng) {
    printf("Do env\n");
    for (char** env_var = __environ; *env_var != NULL; env_var++) {
        puts(*env_var);
    }
}

void handle_buildin_export(Token_t* tokens, u_int32_t tokens_leng) {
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

void handle_buildin_exit(Token_t* tokens, u_int32_t tokens_leng) {
    global_state.EXIT_GRACEFULLY = true;
}

Cmd_Handler_map_entry_t cmd_handler_map[] = {
    {"cd", handle_buildin_cd},
    {"export", handle_buildin_export},
    {"exit", handle_buildin_exit}
    //{"env", handle_buildin_env}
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

int execvp_ignore_redirect(Token_t command, Token_t* tokens, u_int32_t tokens_length){
    u_int32_t length = 0;
    Token_t* tokens_without_redirect = (Token_t*)malloc((tokens_length + 1) * sizeof(Token_t));
    int result = 0;
    //tokens_without_redirect[0] = command;

    for (u_int32_t i = 0; tokens[i] != NULL; i++) {
        if (tokens[i][0] != '>') {
            tokens_without_redirect[length++] = tokens[i];
        }
    }
    tokens_without_redirect[length] = NULL;

    result = execvp(tokens_without_redirect[0], tokens_without_redirect);
    free(tokens_without_redirect);

    return result;
}

void execute_buildin_command(Token_t* tokens, u_int32_t tokens_length, CommandExecutionResult_t* execution_result) {
    Handler_fn handler = find_buildin_handler(tokens[0]);

    if (handler == NULL) {
        print_command_not_found();
    }

    handler(tokens, tokens_length);
}

void remove_nth_token(Token_t* tokens, u_int32_t tokens_length, u_int32_t n) {
    if (tokens[n] == NULL || n >= tokens_length) {
        return;
    }

    free(tokens[n]);

    for (u_int32_t i = n; tokens[i] != NULL; i++) {
        tokens[i] = tokens[i + 1];
    }
    //memcpy(tokens + n, tokens + n + 1, (tokens_length - n - 1) * sizeof(Token_t));
    //tokens[tokens_length - 1] = NULL;
}

int* find_stdout_redirect_targets(Token_t* tokens, u_int32_t tokens_length, u_int32_t* targets_num) {
    u_int32_t* ids = (u_int32_t*)malloc(tokens_length * sizeof(int));
    int* fds;
    u_int32_t j = 0;

    for (u_int32_t i = 1; i < tokens_length; i++) { // assuming first token is the command
        if (tokens[i][0] == '>') {
            ids[j++] = i;
        }
    }

    *targets_num = j;

    fds = (int*)malloc(*targets_num * sizeof(int));

    /* Idea:
    For every token: open file descriptor by the name, specified in token, 
    then remove this token from the list of tokens by moving
    everyting one place to the left (since we don't want this argument to appear during program execution)
    */

    for (u_int32_t i = 0; i < *targets_num; i++){
        Token_t current_target = tokens[ids[i]];
        //printf("Target: %s\n", current_target + 1);
        fds[i] = open(current_target + 1, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        //printf("Removing %d-th token %s\n", ids[i] - i, tokens[ids[i] - i]);
        //remove_nth_token(tokens, tokens_length, ids[i] - i);
        //printf("Removing %d-th token, len = %d\n", ids[i], tokens_length);
        /*
        int j;
        for (j = ids[i] - i; j < tokens_length - i; j++) {
            printf("%s <- %s\n", tokens[j], tokens[j + 1]);
            memcpy(tokens + j, tokens + j + 1, sizeof(Token_t));
        }
        */
        //tokens[j] = NULL;
        //free(tokens[tokens_length - i - 1]);
        //tokens[tokens_length - i - 1] = NULL;
        //memset(tokens + j, tokens + j + 1, sizeof(Token_t));
        //printf("Length now: %d\n", tokens_length - i - 1);
        //memcpy(tokens + ids[i], tokens + ids[i] + 1, (tokens_length - ids[i] - 1) * sizeof(Token_t));
        //targets[i] = (Token_t)malloc(strlen(current_target) * sizeof(char));
        //strcpy(targets[i], current_target + 1);
    }
    /*
    for (int k = 0; tokens[k] != NULL; k++) {
        puts(tokens[k]);
        //tokens[k] = NULL;
    }
    */
    free(ids);
    return fds;
}

void execute_custom_command(Token_t* tokens, u_int32_t tokens_length, CommandExecutionResult_t* execution_result, int* pid, int* prev_pipe_read_fd, bool is_last, bool is_single){
    int pipefd[2];

    if (is_single) {
        pipefd[0] = STDIN_FILENO;
        pipefd[1] = STDOUT_FILENO;
    }

    if (!is_single && is_last) {
        if (pipe(pipefd) == -1) {
            perror("pipe creation failed");
            print_execution_error();
            // Attempt to clean up and continue waiting for launched children
            exit(1);
        }
    }

        // 2. Fork the current command
    *pid = fork();

    if (*pid == -1) {
        perror("fork failed");
        print_execution_error();
        // Clean up resources and exit loop
        exit(1);
    }

    if (*pid == 0) {
        // --- CHILD PROCESS ---
        // A. INPUT REDIRECTION (for all commands except the first)
        // If the input is supposed to come from a pipe (not STDIN_FILENO)
        printf("Child %s\n", tokens[0]);
        if (*prev_pipe_read_fd != STDIN_FILENO) {
            // Redirect stdin (FD 0) to the read end of the previous pipe
            if (dup2(*prev_pipe_read_fd, STDIN_FILENO) == -1) {
                perror("dup2 failed for stdin");
                print_execution_error();
                _exit(1);
            }
            // Child closes its inherited copy of the previous pipe's read end
            close(*prev_pipe_read_fd); 
        }
        
        // B. OUTPUT REDIRECTION (for all commands except the last)
        // If the output needs to go to a pipe
        if (!is_single && is_last) {
            // Redirect stdout (FD 1) to the write end of the current pipe
            if (dup2(pipefd[1], STDOUT_FILENO) == -1) {
                perror("dup2 failed for stdout");
                print_execution_error();
                _exit(1);
            }
            // Child closes its inherited copies of the current pipe's FDs
            close(pipefd[1]); // Close write end (copied to FD 1)
            close(pipefd[0]); // Close read end (not needed by writer)
        }

        u_int32_t stdout_targets_num;
        int* stdout_targets = find_stdout_redirect_targets(tokens, tokens_length, &stdout_targets_num);
        if (stdout_targets_num != 0 && dup2(stdout_targets[stdout_targets_num - 1], STDOUT_FILENO) == -1) {
            perror("dup2 failed for last stdout_targets");
            print_execution_error();
            exit(1);
        }
        for (u_int32_t i = 0; i < stdout_targets_num; i++) {
            close(stdout_targets[i]);
        }

        if (is_buildin(tokens[0])) {
            _exit(0); // don't do anything, exit immediately
        } else if (execvp_ignore_redirect(tokens[0], tokens, tokens_length) == -1) { // C. Execute the command
            perror("execvp failed");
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
    } else {
        // --- PARENT PROCESS ---
        
        // 3. PARENT CLEANUP and FD Management
        
        // A. Close the read end of the previous pipe (it's not needed anymore 
        // since the child now owns the necessary FD 0 copy).
        if (*prev_pipe_read_fd != STDIN_FILENO) {
            close(*prev_pipe_read_fd);
        }
        
        // B. If a new pipe was created, manage its FDs for the next iteration
        if (!is_single && is_last) {
            // Parent MUST close the write end of the new pipe immediately.
            // This prevents the child (writer) from hanging the next command (reader).
            close(pipefd[1]); 
            
            // Store the read end for the next iteration's input
            *prev_pipe_read_fd = pipefd[0]; 
        }
    }
}

size_t count_entries(char* raw_command, char chr) {
    size_t res = 0;
    for (char* c = raw_command; (*c) != '\0'; c++) if (*c == chr) res++;
    return res;
}

void wait_child_finish(int pid) {
    int status;
    if (waitpid(pid, &status, 0) == -1 && errno != ECHILD) {
        perror("waitpid error");
        print_execution_error();
    }

    if (WIFEXITED(status)) {
        // 2. Extract the actual exit code (0-255)
        int exit_code = WEXITSTATUS(status);
        if (exit_code != 0) {
            printf("  -> Child %d exited with Code: %d\n", pid, exit_code);
            if (exit_code == 127)
                print_command_not_found();
            else
                print_execution_error();
        }
    }
    // NOTE: don't know if this check is really necessary 
    else if (WIFSIGNALED(status)) {
        // The process was terminated by a signal (e.g., kill, Ctrl+C)
        printf("Child (PID %d) terminated by signal %d.\n", pid, WTERMSIG(status));
        print_execution_error();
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

CommandExecutionResult_t* execute_single_command(char* command, CommandExecutionResult_t* execution_result) {
    u_int32_t tokens_length;
    Token_t* tokens = tokenize(command, &tokens_length, ' ');

    if (is_buildin(tokens[0])) {
        execute_buildin_command(tokens, tokens_length, execution_result);
    } else {
        int pid;
        int prev_pipe_read_fd = STDIN_FILENO;

        execute_custom_command(
            tokens, tokens_length, execution_result, 
            &pid, &prev_pipe_read_fd, 
            true, IS_SINGLE_COMMAND
        );

        wait_child_finish(pid);
    }
    clean_tokens(tokens, tokens_length);

    return execution_result;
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

CommandExecutionResult_t* execute_commands_worflow(char* raw_command, CommandExecutionResult_t* result) {
    u_int32_t num_cmds;
    Token_t* commands = tokenize(raw_command, &num_cmds, '|');

    u_int32_t i;
    // prev_pipe_read_fd holds the file descriptor for the read end of the pipe 
    // that the current command (i) should read its input from.
    // It is initialized to STDIN_FILENO (0) for the first command.
    int prev_pipe_read_fd = STDIN_FILENO;
    
    if (num_cmds == 1) {
        // it's a single command
        execute_single_command(raw_command, result);
        puts("Cleaninig tokens");
        printf("%u, %u", commands[0], raw_command);
        clean_tokens(commands, num_cmds);
        return result;
    }
    // it's a pipeline of commands
    pid_t pids[num_cmds]; // To store all child PIDs for later waiting

    for (i = 0; i < num_cmds; i++) {
        //execute_single_command(commands[i], result, &pids[i], &prev_pipe_read_fd, (i < num_cmds - 1));   
        u_int32_t tokens_length;
        Token_t* tokens = tokenize(commands[i], &tokens_length, ' ');

        execute_custom_command(
            tokens, tokens_length, result, 
            &pids[i], &prev_pipe_read_fd, 
            (i < num_cmds - 1), IS_NOT_SINGLE_COMMAND
        );
        puts("Cleaninig tokens");
        clean_tokens(tokens, tokens_length);
    }

    // 4. FINAL PARENT CLEANUP: Close the last pipe read end
    if (prev_pipe_read_fd != STDIN_FILENO) {
        close(prev_pipe_read_fd); 
    }
    
    // 5. Wait for all children to finish

    for (u_int32_t j = 0; j < num_cmds; j++) {
        wait_child_finish(pids[j]);
    }

    puts("Cleaning commands");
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

    init_environment();

    while(1) {
        print_prompt();

        //printf("My PID: %d\n", getpid());
        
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

        if (raw_command != NULL)
            cleanup(raw_command);
    }

    return 0;
}
