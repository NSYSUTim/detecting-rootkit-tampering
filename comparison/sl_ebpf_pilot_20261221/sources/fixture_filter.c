/* Controlled fault injection: loaded only into the disposable test child. */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <string.h>
struct dirent64 *readdir64(DIR *d) {
    static struct dirent64 *(*next)(DIR *);
    if(!next) next=dlsym(RTLD_NEXT,"readdir64");
    struct dirent64 *e;
    do { e=next(d); } while(e && !strncmp(e->d_name,"sl_pilot_hidden_",16));
    return e;
}
