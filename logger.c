#define _GNU_SOURCE
#include <time.h>
#include <stdio.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <openssl/md5.h>
#include <errno.h>

FILE *
fopen(const char *path, const char *mode) 
{

	FILE *original_fopen_ret;
	FILE *(*original_fopen)(const char*, const char*);

	char date_string[50];
	char time_string[50];
	char message[256];
	char buf[256];
	unsigned char fingerprint[MD5_DIGEST_LENGTH];

	time_t cur_time;
	struct tm* time_info;

	int access_type;
	int access_denied = 0;
	int fd;
	int bytes_read;
	int uid;
	MD5_CTX ctx;

	memset(message, 0, sizeof(message));
	

	/*Checking if the file exists before opening it.*/
	if(access(path, F_OK) == 0){
		access_type = 1;
		int wflag = strcmp(mode, "w");
		int wplusflag = strcmp(mode, "w+");
		if( !wflag || !wplusflag == 1){
			access_type = 3;
		}
	}else{
		access_type = 0;
	}


	/*Getting the time and date.*/
	time(&cur_time);
	time_info = localtime(&cur_time);
	/*Formatting date.*/
	strftime(date_string, sizeof(date_string), "%d/%m/%Y", time_info);
	/*Formatting time*/
	strftime(time_string, sizeof(time_string), "%H:%M:%S", time_info);

	/*Opening file in read-only mode, this is done to calculate the md5 checksum. The calling user should 
	always have read permission or else the checksum wont be able to be calculated.*/
	fd = open(path, O_RDONLY);
	MD5_Init(&ctx);
	bytes_read = read(fd, message, sizeof(message));
	while(bytes_read > 0){
		MD5_Update(&ctx, message, bytes_read);
		bytes_read = read(fd, message, sizeof(message));
	}
	MD5_Final(fingerprint, &ctx);
	close(fd);

	/* call the original fopen function */
	original_fopen = dlsym(RTLD_NEXT, "fopen");
	original_fopen_ret = (*original_fopen)(path, mode);

	/*Checking if permission was denied*/
	if(errno == EACCES){
		access_denied = 1;
	}

	uid = geteuid();
	/*Changing to root in order to write to the log file.*/
	seteuid(0);
	/*Opening a new file to store the logging information using the original fopen function.*/
	fd = open("file_logging.log", O_WRONLY | O_APPEND | O_CREAT, 0666);
	/*Writing the user id.*/
	sprintf(buf, "User id=%d\n", uid);
	write(fd, buf, strlen(buf));
	/*Writing the file path*/
	sprintf(buf, "File path=%s\n", realpath(path, NULL));
	write(fd, buf, strlen(buf));
	/*Writing the file name.*/
	sprintf(buf, "File name=%s\n", path);
	write(fd, buf, strlen(buf));
	/*Writing date.*/
	sprintf(buf, "Date=%s\n", date_string);
	write(fd, buf, strlen(buf));
	/*Writing time*/
	sprintf(buf, "Timestamp=%s\n", time_string);
	write(fd, buf, strlen(buf));
	/*Writing access type*/
	sprintf(buf, "Access type=%d\n", access_type);
	write(fd, buf, strlen(buf));
	/*Writing access denied*/
	sprintf(buf, "Access Denied=%d\n", access_denied);
	write(fd, buf, strlen(buf));
	/*Writing the md5 checksum*/
	sprintf(buf, "File fingerprint=");
	write(fd, buf, strlen(buf));
	for(int i = 0 ; i < MD5_DIGEST_LENGTH; i++){
		sprintf(buf, "%02x", fingerprint[i]);
		write(fd, buf, strlen(buf));
	}
	sprintf(buf, "\n");
	write(fd, buf, strlen(buf));

	close(fd);

	/*Changing back to whatever it was before.*/
	seteuid(uid);

	return original_fopen_ret;
}


size_t 
fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream) 
{

	size_t original_fwrite_ret;
	size_t (*original_fwrite)(const void*, size_t, size_t, FILE*);

	char date_string[50];
	char time_string[50];
	char message[256];
	char buf[256];
	char path[128];

	unsigned char fingerprint[MD5_DIGEST_LENGTH];

	time_t cur_time;
	struct tm* time_info;

	int access_type = 2;
	int access_denied = 0;
	int fd;
	int bytes_read;
	int uid;

	MD5_CTX ctx;

	memset(path, 0, sizeof(path));
	memset(message, 0, sizeof(message));

	/*Getting file path from FILE* */
	fd = fileno(stream);
	sprintf(buf, "/proc/self/fd/%d", fd);
	readlink(buf, path, sizeof(path)-1);

	/*Getting the time and date.*/
	time(&cur_time);
	time_info = localtime(&cur_time);
	/*Formatting date.*/
	strftime(date_string, sizeof(date_string), "%d/%m/%Y", time_info);
	/*Formatting time*/
	strftime(time_string, sizeof(time_string), "%H:%M:%S", time_info);

	/*Opening file in read-only mode, this is done to calculate the md5 checksum. The calling user should 
	always have read permission or else the checksum wont be able to be calculated.*/
	fd = open(basename(path), O_RDONLY);
	MD5_Init(&ctx);
	bytes_read = read(fd, message, sizeof(message));
	while(bytes_read > 0){
		MD5_Update(&ctx, message, bytes_read);
		bytes_read = read(fd, message, sizeof(message));
	}
	MD5_Final(fingerprint, &ctx);
	close(fd);

	original_fwrite = dlsym(RTLD_NEXT, "fwrite");
	original_fwrite_ret = (*original_fwrite)(ptr, size, nmemb, stream);

	/*Checking if permission was denied*/
	if(errno == EACCES){
		access_denied = 1;
	}

	uid = geteuid();
	/*Changing to root in order to write to the log file.*/
	seteuid(0);
	/*Opening a new file to store the logging information using the original fopen function.*/
	fd = open("file_logging.log", O_WRONLY | O_APPEND | O_CREAT, 0666);
	/*Writing the user id.*/
	sprintf(buf, "User id=%d\n", uid);
	write(fd, buf, strlen(buf));
	/*Writing the file path*/
	sprintf(buf, "File path=%s\n", path);
	write(fd, buf, strlen(buf));
	/*Writing the file name.*/
	sprintf(buf, "File name=%s\n", basename(path));
	write(fd, buf, strlen(buf));
	/*Writing date.*/
	sprintf(buf, "Date=%s\n", date_string);
	write(fd, buf, strlen(buf));
	/*Writing time*/
	sprintf(buf, "Timestamp=%s\n", time_string);
	write(fd, buf, strlen(buf));
	/*Writing access type*/
	sprintf(buf, "Access type=%d\n", access_type);
	write(fd, buf, strlen(buf));
	/*Writing access denied*/
	sprintf(buf, "Access Denied=%d\n", access_denied);
	write(fd, buf, strlen(buf));
	/*Writing the md5 checksum*/
	sprintf(buf, "File fingerprint=");
	write(fd, buf, strlen(buf));
	for(int i = 0 ; i < MD5_DIGEST_LENGTH; i++){
		sprintf(buf, "%02x", fingerprint[i]);
		write(fd, buf, strlen(buf));
	}
	sprintf(buf, "\n");
	write(fd, buf, strlen(buf));

	close(fd);

	/*Changing back to whatever it was before.*/
	seteuid(uid);

	return original_fwrite_ret;
}

