#ifndef OSX_LOADER_WAIT_H
#define OSX_LOADER_WAIT_H

#include <signal.h>
#include <unistd.h>

static volatile sig_atomic_t osx_loader_exiting;

static void osx_loader_on_signal(int signo)
{
	(void)signo;
	osx_loader_exiting = 1;
}

static inline void osx_loader_install_signals(void)
{
	struct sigaction sa = { 0 };

	sigemptyset(&sa.sa_mask);
	sa.sa_handler = osx_loader_on_signal;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
}

static inline void osx_loader_wait(void)
{
	osx_loader_install_signals();
	while (!osx_loader_exiting)
		pause();
}

#endif /* OSX_LOADER_WAIT_H */
