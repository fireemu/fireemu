import time

from firebase_functions import https_fn


@https_fn.on_request()
def timestamp(req: https_fn.Request) -> https_fn.Response:
    return https_fn.Response(str(int(time.time())))
