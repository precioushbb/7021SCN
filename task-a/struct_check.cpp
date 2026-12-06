#include <cstddef>
#include <cstdio>

struct LoginState
{
    char name_buffer[64];
    bool is_authenticated;
};

int main()
{
    printf("sizeof(LoginState)=%zu\n", sizeof(LoginState));
    printf("offsetof(name_buffer)=%zu\n", offsetof(LoginState, name_buffer));
    printf("offsetof(is_authenticated)=%zu\n", offsetof(LoginState, is_authenticated));
}