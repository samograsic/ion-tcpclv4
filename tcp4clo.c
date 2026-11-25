/*
	tcp4clo.c:	placeholder outduct daemon for the ION TCPCLv4
			convergence-layer adapter.

	TCPCLv4 sessions are bidirectional, so all outducts of the
	"tcp4" (or "tcp") protocol are drained by threads of the
	tcp4cli daemon, which owns every session.  This program exists
	only so that outduct definitions can cite a command, exactly
	as ION's tcpclo does for TCPCLv3.  It exits immediately.

	Example bpadmin configuration:

		a protocol tcp4
		a induct tcp4 0.0.0.0:4556 tcp4cli
		a outduct tcp4 peer.example.org:4556 tcp4clo

	Author: Samo Grasic, LateLab AB, Sweden
									*/
#include "bpP.h"

#if defined (ION_LWT)
int	tcp4clo(saddr a1, saddr a2, saddr a3, saddr a4, saddr a5,
		saddr a6, saddr a7, saddr a8, saddr a9, saddr a10)
{
#else
int	main(int argc, char *argv[])
{
	(void) argc;
	(void) argv;
#endif
	if (bp_attach() < 0)
	{
		putErrmsg("tcp4clo can't attach to BP.", NULL);
		return 0;
	}

	writeMemo("[i] tcp4clo: tcp4 outducts are drained by tcp4cli \
threads; nothing to do.");
	bp_detach();
	return 0;
}
