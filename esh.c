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
Token_t* tokenize(char*, size_t*, char separator);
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

u_int32_t count_tokens(char* command, char separator) {
    if (command == NULL) return 0;
    u_int32_t tokens = 0;

    for (u_int32_t i = 0; i < strlen(command); i++) {
        if (command[i] == separator) tokens++;
    }

    return tokens;
}

Token_t* tokenize(char* command, size_t* tokens_len, const char separator) {
    // returns tokens of the command (all words, separated by space)
    u_int32_t tokens_length = count_tokens(command, separator) + 1;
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
    const char* pattern = "^(\\s*\\|+)|(\\|+\\s*\\|+)|(\\|+\\s*)$"; // multiple pipes in row or spaces between pipes

    processed_raw_command = (char*)malloc((bytes_read + 1) * sizeof(char));    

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
    int pipe_fd[2];

    if (pipe(pipe_fd) == -1) {
        perror("Pipe failed");
        close(pipe_fd[0]);
        close(pipe_fd[1]);
        print_execution_error();
        return;
    }


    pid = fork();

    if (pid == -1) {
        print_execution_error();
    } else if (pid == 0) {
        // CHILD process
        //close(pipe_fd[1]);

        printf("Child %s\n", tokens[0]);
        if (strcmp(tokens[0], "ls") == 0){
            close(pipe_fd[0]);

            // Redirect standard output (FD 1) to the pipe's write end.
            // After this, any output to stdout goes into the pipe.
            if (dup2(pipe_fd[1], STDOUT_FILENO) == -1) {
                perror("dup2 failed for writer stdout");
                _exit(1);
            }

            // Close the old write end, as FD 1 is now pointing to the pipe.
            close(pipe_fd[1]);

        } else {
            close(pipe_fd[1]);

        // Redirect standard input (FD 0) to the pipe's read end.
        // After this, cmdB reads its input from the pipe.
            if (dup2(pipe_fd[0], STDIN_FILENO) == -1) {
                perror("dup2 failed for reader stdin");
                _exit(1);
            }

        // Close the old read end, as FD 0 is now pointing to the pipe.
            close(pipe_fd[0]);
        }
        //printf("Pipe_fd[1]: %d\n", pipe_fd[1]);
        //fflush(stdout);

        // 3. Close the old write end (dup2 made a copy, so this is clean up)
        //close(pipe_fd[1]);

        execvp(tokens[0], tokens);

        if (errno == ENOENT){
            print_command_not_found();
        }
    } else {
        // PARENT process
        close(pipe_fd[0]);
        close(pipe_fd[1]);

        int status;

        
        if (waitpid(pid, &status, 0) == -1) {
            print_execution_error();
        } else if (WIFEXITED(status)) {
            int exit_code = WEXITSTATUS(status);

            if (exit_code != 0) {
                puts("Err");
                print_execution_error();
            }
        }
        //close(pipe_fd[1]);
    }
}

size_t count_entries(char* raw_command, char chr) {
    u_int32_t res = 0;
    for (char* c = raw_command; (*c) != '\0'; c++) if (*c == chr) res++;
    return res;
}
/*
CommandExecutionResult_t* execute_commands_worflow(char* raw_command, CommandExecutionResult_t* execution_result){
    size_t commands_num = 0;
    Token_t* commands = tokenize(raw_command, &commands_num, '|');

    for (size_t i = 0; i < commands_num; i++) {
        execute_single_command(commands[i], execution_result);
    }
    clean_tokens(commands, commands_num);
    
    return execution_result;
}
*/
CommandExecutionResult_t* execute_single_command(char* command, CommandExecutionResult_t* execution_result, int* pid, int* prev_pipe_read_fd, bool is_last, bool is_first) {
    size_t tokens_length;
    Token_t* tokens = tokenize(command, &tokens_length, ' ');

    if (is_buildin(tokens[0])) {
        execute_buildin_command(tokens, tokens_length, execution_result);
    } else {
        //execute_custom_command(tokens, tokens_length, execution_result);
        int pipefd[2];

        if (is_last) {
            if (pipe(pipefd) == -1) {
                perror("pipe creation failed");
                // Attempt to clean up and continue waiting for launched children
                exit(1);
            }
        }

        // 2. Fork the current command
        *pid = fork();

        if (*pid == -1) {
            perror("fork failed");
            // Clean up resources and exit loop
            exit(1);
        }

        if (*pid == 0) {
            // --- CHILD PROCESS ---

            // A. INPUT REDIRECTION (for all commands except the first)
            // If the input is supposed to come from a pipe (not STDIN_FILENO)
            puts("Child");
            if (*prev_pipe_read_fd != STDIN_FILENO) {
                // Redirect stdin (FD 0) to the read end of the previous pipe
                if (dup2(*prev_pipe_read_fd, STDIN_FILENO) == -1) {
                    perror("dup2 failed for stdin");
                    _exit(1);
                }
                // Child closes its inherited copy of the previous pipe's read end
                close(*prev_pipe_read_fd); 
            }
            
            // B. OUTPUT REDIRECTION (for all commands except the last)
            // If the output needs to go to a pipe
            if (is_last) {
                // Redirect stdout (FD 1) to the write end of the current pipe
                if (dup2(pipefd[1], STDOUT_FILENO) == -1) {
                    perror("dup2 failed for stdout");
                    _exit(1);
                }
                // Child closes its inherited copies of the current pipe's FDs
                close(pipefd[1]); // Close write end (copied to FD 1)
                close(pipefd[0]); // Close read end (not needed by writer)
            }
            
            // C. Execute the command
            if (execvp(tokens[0], tokens) == -1) {
                perror("execvp failed");
                _exit(127); 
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
            if (is_last) {
                // Parent MUST close the write end of the new pipe immediately.
                // This prevents the child (writer) from hanging the next command (reader).
                close(pipefd[1]); 
                
                // Store the read end for the next iteration's input
                *prev_pipe_read_fd = pipefd[0]; 
            }
        }
        //clean_tokens(tokens, tokens_length);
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

CommandExecutionResult_t* execute_full_pipeline(char* raw_command, CommandExecutionResult_t* result) {
    size_t num_cmds = 0;
    Token_t* commands = tokenize(raw_command, &num_cmds, '|');
    
    int i;
    // prev_pipe_read_fd holds the file descriptor for the read end of the pipe 
    // that the current command (i) should read its input from.
    // It is initialized to STDIN_FILENO (0) for the first command.
    int prev_pipe_read_fd = STDIN_FILENO;
    pid_t pids[num_cmds]; // To store all child PIDs for later waiting

    for (i = 0; i < num_cmds; i++) {

        execute_single_command(commands[i], result, &pids[i], &prev_pipe_read_fd, (i < num_cmds - 1), (prev_pipe_read_fd != STDIN_FILENO));

        // 1. Create the pipe if this is NOT the last command
        
    } // End of for loop

    // 4. FINAL PARENT CLEANUP: Close the last pipe read end
    if (prev_pipe_read_fd != STDIN_FILENO) {
        close(prev_pipe_read_fd); 
    }
    
    // 5. Wait for all children to finish
    int status;
    for (int j = 0; j < i; j++) {
        if (waitpid(pids[j], &status, 0) == -1 && errno != ECHILD) {
             perror("waitpid error");
        }
    }

    clean_tokens(commands, num_cmds);
    
    printf("\n--- Pipeline execution complete ---\n");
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

        printf("My PID: %d\n", getpid());
        
        raw_command = read_command_from_terminal();

        if (raw_command != NULL){
            execute_full_pipeline(raw_command, &result);
            //execute_single_command(raw_command, &result);
            //execute_commands_worflow(raw_command, &result);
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
