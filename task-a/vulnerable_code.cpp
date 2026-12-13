

#include <cstring>
#include <iostream>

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
