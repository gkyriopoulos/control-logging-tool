#include <stdio.h>
#include <string.h>

int main() 
{
	int i;
	size_t bytes;
	FILE *file;
	char filenames[10][7] = {"file_0", "file_1", 
			"file_2", "file_3", "file_4",
			"file_5", "file_6", "file_7", 		
			"file_8", "file_9"};


	printf("Current euid(): %d\n", geteuid());

	/* Creating files and opening them on w+ mode*/
	for (i = 0; i < 10; i++) {
		file = fopen(filenames[i], "w+");
		if (file == NULL) {
			//printf("fopen error\n");
		}
		else {
			bytes = fwrite(filenames[i], 1, strlen(filenames[i]), file);
			fclose(file);
		}
	}

	/*Opening the same files on a+ and appending*/
	for (i = 0; i < 10; i++) {
		file = fopen(filenames[i], "a+");
		if (file == NULL) {
			//printf("fopen error\n");
		}
		else {
			bytes = fwrite(filenames[i], 1, strlen(filenames[i]), file);
			fclose(file);
		}
	}

	/*Malicious user 1.*/
	seteuid(50);
	printf("Current euid(): %d\n", geteuid());

	/*This shouldn't work.*/
	for (i = 0; i < 10; i++) {
		file = fopen(filenames[i], "a+");
		if (file == NULL) {
			//printf("fopen error\n");
		}
		else {
			bytes = fwrite(filenames[i], 1, strlen(filenames[i]), file);
			fclose(file);
		}

	}

	/*Changing back to root*/
	seteuid(0);

	/*Malicious user 2.*/
	seteuid(20);
	printf("Current euid(): %d\n", geteuid());

	/*This shouldn't work.*/
	for (i = 0; i < 10; i++) {
		file = fopen(filenames[i], "a+");
		if (file == NULL){
			//printf("fopen error\n");
		} 
		else {
			bytes = fwrite(filenames[i], 1, strlen(filenames[i]), file);
			fclose(file);
		}

	}

	int j = 0;
	/*Changing the file_0 2 times as root at the next call of fopen the filefingerprint has to change 2 times*/
	/*This means that user two has tried to "edit" the file 2 times*/
	for(j = 0; j < 2 ; j++){
		seteuid(0);
		for (i = 0; i < 1; i++) {
			file = fopen(filenames[i], "a+");
			if (file == NULL){
				//printf("fopen error\n");
			}
			else {
				bytes = fwrite(filenames[i], 1, strlen(filenames[i]), file);
				fclose(file);
			}
		}
		seteuid(20);
		for (i = 0; i < 1; i++) {
			file = fopen(filenames[i], "a+");
			if (file == NULL){
				//printf("fopen error\n");
			}
			else {
				bytes = fwrite(filenames[i], 1, strlen(filenames[i]), file);
				fclose(file);
			}
		}
	}


}
