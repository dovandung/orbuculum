#include "stream_win32.h"

#define SELF( stream ) ( ( struct Win32Stream* )( stream ) )

// ====================================================================================================
// ====================================================================================================
// ====================================================================================================
// Private routines
// ====================================================================================================
// ====================================================================================================
// ====================================================================================================

// ====================================================================================================
static uint32_t _convertTimeout( const struct timeval *timeout )
{
    if ( timeout != NULL )
    {
        return ( timeout->tv_sec * ( uint64_t )1000 ) + ( timeout->tv_usec / 1000 );
    }
    else
    {
        return INFINITE;
    }
}

// ====================================================================================================
static enum ReceiveResult _win32StreamReceive( struct Stream *stream, void *buffer, size_t bufferSize,
        struct timeval *timeout, size_t *receivedSize )
{
    struct Win32Stream *self = SELF( stream );

    *receivedSize = 0;

    OVERLAPPED asyncRead;
    memset( &asyncRead, 0, sizeof( asyncRead ) );
    asyncRead.hEvent = self->readDoneEvent;
    asyncRead.Offset = self->readOffset & UINT32_MAX;
    asyncRead.OffsetHigh = ( self->readOffset >> 32 ) & UINT32_MAX;

    DWORD bytesRead;
    bool readResult = ReadFile( self->source, buffer, bufferSize, &bytesRead, &asyncRead );

    if ( readResult )
    {
        /* Completed at once: the next read has to start after it (this was left out, so the same */
        /* piece of a file would have been read again)                                            */
        *receivedSize = bytesRead;
        self->readOffset += bytesRead;
        return RECEIVE_RESULT_OK;
    }

    if ( GetLastError() != ERROR_IO_PENDING )
    {
        return RECEIVE_RESULT_ERROR;
    }

    // async operation

    /* A read from a file is waited for however long it takes. With the timeout of the caller (1 ms */
    /* in orbprofile) a read that needs the disk was given up and started again for ever when the  */
    /* file was not in the cache: the program sat there doing nothing.                              */
    DWORD waitResult = WaitForSingleObjectEx( self->readDoneEvent, self->isFile ? INFINITE : _convertTimeout( timeout ), true );

    if ( waitResult == WAIT_TIMEOUT )
    {
        /* Give up on this read. It may complete in the moment between the timeout and the cancel   */
        /* taking effect, and then its data are already in the caller's buffer: they must be handed */
        /* over, not thrown away with the timeout (which lost a piece of the stream now and then).  */
        CancelIoEx( self->source, &asyncRead );
        WaitForSingleObjectEx( self->readDoneEvent, INFINITE, true );
        bytesRead = 0;
        GetOverlappedResult( self->source, &asyncRead, &bytesRead, true );

        if ( bytesRead == 0 )
        {
            return RECEIVE_RESULT_TIMEOUT;
        }

        *receivedSize = bytesRead;
        self->readOffset += bytesRead;
        return RECEIVE_RESULT_OK;
    }

    if ( GetOverlappedResult( self->source, &asyncRead, &bytesRead, true ) == 0 )
    {
        if ( GetLastError() != ERROR_HANDLE_EOF )
        {
            return RECEIVE_RESULT_ERROR;
        }
    }

    *receivedSize = bytesRead;

    if ( bytesRead == 0 )
    {
        if ( GetLastError() == ERROR_HANDLE_EOF )
        {
            return RECEIVE_RESULT_EOF;
        }
        else
        {
            return RECEIVE_RESULT_TIMEOUT;
        }
    }

    self->readOffset += bytesRead;
    return RECEIVE_RESULT_OK;
}

// ====================================================================================================
static void _win32StreamCloseInner( struct Stream *stream )
{
    struct Win32Stream *self = SELF( stream );
    streamWin32Close( self );
}

// ====================================================================================================
// ====================================================================================================
// ====================================================================================================
// Publicly available routines
// ====================================================================================================
// ====================================================================================================
// ====================================================================================================

// ====================================================================================================
bool streamWin32Initialize( struct Win32Stream *stream, HANDLE sourceHandle )
{
    if ( sourceHandle == INVALID_HANDLE_VALUE )
    {
        return false;
    }

    stream->base.receive = _win32StreamReceive;
    stream->base.close = _win32StreamCloseInner;
    stream->source = sourceHandle;
    stream->readDoneEvent = CreateEvent( NULL, FALSE, FALSE, NULL );

    return true;
}

// ====================================================================================================
void streamWin32Close( struct Win32Stream *stream )
{
    if ( stream->source != INVALID_HANDLE_VALUE )
    {
        CancelIo( stream->source );
        CloseHandle( stream->source );
        stream->source = INVALID_HANDLE_VALUE;
    }

    CloseHandle( stream->readDoneEvent );
    stream->readDoneEvent = INVALID_HANDLE_VALUE;
}