#ifndef RSA_ASSIGN_1_FUNCS   /* Include guard */
#define RSA_ASSIGN_1_FUNCS

int key_generation(char* pubkey_file, char* privkey_file);
int encrypt(char* pubkey_file, char* input_file, char* output_file);
int decrypt(char* privkey_file, char* input_file, char* output_file);

#endif // FOO_H_