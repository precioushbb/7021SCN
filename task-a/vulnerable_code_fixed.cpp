

#include <iostream>
#include <stdexcept>
#include <string>

constexpr std::size_t kMaxNameLength = 63; // mirrors original intent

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
    std::string name; // dynamically sized, bounds-checked
    bool is_authenticated = false;
};

void process_login(const std::string &user_supplied_name)
{
    if (user_supplied_name.empty())
    {
        throw std::invalid_argument("name must not be empty");
    }
    if (user_supplied_name.size() > kMaxNameLength)
    {
        throw std::invalid_argument("name exceeds maximum allowed length");
    }

    LoginState state;
    state.name = user_supplied_name;

    std::cout << "Hello, " << state.name << "\n";
    grant_access(state.is_authenticated);
}

int main(int argc, char *argv[])
{
    if (argc < 2)
    {
        std::cout << "Usage: " << argv[0] << " <name>\n";
        return 1;
    }

    try
    {
        process_login(argv[1]);
    }
    catch (const std::exception &e)
    {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }

    return 0;
}
