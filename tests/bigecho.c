/*
	bigecho.c:	test tool -- echoes each received bundle's FULL
			payload back to its source.  ION's bpecho
			truncates payloads to 1024 bytes, which makes it
			unusable for testing large / multi-segment
			transfers.

	Usage:	bigecho <own endpoint ID>

	Author: Samo Grasic, LateLab AB, Sweden
									*/
#include "bp.h"

static BpSAP	sap;
static int	running = 1;

static void	handleQuit(int signum)
{
	running = 0;
	bp_interrupt(sap);
}

int	main(int argc, char **argv)
{
	Sdr		sdr;
	BpDelivery	dlv;
	ZcoReader	reader;
	ReqAttendant	attendant;
	char		source[256];
	char		*data;
	vast		len;
	SdrObject		extent;
	SdrObject		zco;
	SdrObject		newBundle;
	unsigned long	echoed = 0;

	if (argc < 2)
	{
		PUTS("Usage: bigecho <own endpoint ID>");
		return 0;
	}

	if (bp_attach() < 0 || bp_open(argv[1], &sap) < 0)
	{
		putErrmsg("bigecho can't attach/open endpoint.", argv[1]);
		return 1;
	}

	if (ionStartAttendant(&attendant) < 0)
	{
		putErrmsg("bigecho can't start attendant.", NULL);
		return 1;
	}

	sdr = bp_get_sdr();
	isignal(SIGINT, handleQuit);
	isignal(SIGTERM, handleQuit);
	while (running)
	{
		if (bp_receive(sap, &dlv, BP_BLOCKING) < 0) break;
		if (dlv.result == BpEndpointStopped) break;
		if (dlv.result != BpPayloadPresent)
		{
			bp_release_delivery(&dlv, 1);
			continue;
		}

		istrcpy(source, dlv.bundleSourceEid, sizeof source);
		len = zco_source_data_length(sdr, dlv.adu);
		data = malloc(len > 0 ? len : 1);
		if (data == NULL)
		{
			bp_release_delivery(&dlv, 1);
			continue;
		}

		zco_start_receiving(dlv.adu, &reader);
		CHKZERO(sdr_begin_xn(sdr));
		if (zco_receive_source(sdr, &reader, len, data) != len)
		{
			sdr_cancel_xn(sdr);
			bp_release_delivery(&dlv, 1);
			free(data);
			continue;
		}

		oK(sdr_end_xn(sdr));
		bp_release_delivery(&dlv, 1);
		CHKZERO(sdr_begin_xn(sdr));
		extent = sdr_malloc(sdr, len);
		if (extent) sdr_write(sdr, extent, data, len);
		free(data);
		if (sdr_end_xn(sdr) < 0 || extent == 0)
		{
			putErrmsg("bigecho: no SDR space.", NULL);
			continue;
		}

		zco = ionCreateZco(ZcoSdrSource, extent, 0, len,
				BP_STD_PRIORITY, 0, ZcoOutbound, &attendant);
		if (zco == 0 || zco == (SdrObject) ERROR
		|| bp_send(sap, source, NULL, 300, BP_STD_PRIORITY,
				NoCustodyRequested, 0, 0, NULL, zco,
				&newBundle) < 1)
		{
			putErrmsg("bigecho can't send echo.", source);
			continue;
		}

		echoed++;
	}

	bp_close(sap);
	ionStopAttendant(&attendant);
	writeErrmsgMemos();
	bp_detach();
	printf("bigecho: echoed %lu bundles\n", echoed);
	return 0;
}
