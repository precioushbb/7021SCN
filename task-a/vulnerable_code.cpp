// vulnerable_code.cpp
//
// Purpose: Educational demonstration of a classic stack-based buffer
// overflow in C++, caused by unbounded copying into a fixed-size
// stack buffer. Do not use patterns like this in real software.
//
// Build (deliberately with protections disabled, for teaching only):
//   g++ -g -O0 -fno-stack-protector -z execstack -no-pie \
//       -o vulnerable_code vulnerable_code.cpp
//
// NOTE: Modern toolchains/OSes enable stack canaries, ASLR, and
// non-executable stacks by default, which is precisely why the flags
// above are needed to reproduce a classic exploit in a lab setting.
// This file is for understanding the bug class and its fix, not for
// attacking any system you don't own or have authorization to test.

#include <cstring>
#include <iostream>

// A function that "authenticates" a user based on a flag that should
// only ever be set by correct-password logic.
void grant_access(bool authenticated)
{
    if (authenticated)
    {
        std::cout << "[grant_access] Access GRANTED.\n";
    }
    else
    {
        std::cout << "[grant_access] Access denied.\n";
    }
}

struct LoginState
{
    char name_buffer[64];  // fixed-size stack buffer
    bool is_authenticated; // sits adjacent in memory on most layouts
};

// VULNERABLE: copies caller-controlled data into a fixed-size buffer
// with no bounds checking. strcpy() keeps writing past the end of
// name_buffer if the input is longer than 63 characters, corrupting
// whatever is stored next on the stack (here, is_authenticated, but
// in general it could be a saved return address or frame pointer).
void process_login(const char *user_supplied_name)
{
    LoginState state{};
    state.is_authenticated = false;

    std::strcpy(state.name_buffer, user_supplied_name); // <-- the bug

    std::cout << "Hello, " << state.name_buffer << "\n";
    grant_access(state.is_authenticated);
}

int main(int argc, char *argv[])
{
    if (argc < 2)
    {
        std::cout << "Usage: " << argv[0] << " <name>\n";
        return 1;
    }
    process_login(argv[1]);
    return 0;
}
